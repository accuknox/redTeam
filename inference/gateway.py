"""Route model calls through the model gateway over SPIRE mTLS (k-spiffe).

The pod holds no model credentials: its SPIFFE identity calls the gateway's
Invoke method, which forwards the HTTP request to the model. The gateway's
address, identity and method are set by the cluster (see `config.gateway_settings`).
`gateway_session()` is a `requests.Session` whose only transport is the gateway,
so generators and judges post OpenAI-style requests to `GATEWAY_URL`.
"""

from __future__ import annotations

import threading
from typing import Any

import requests
from requests.adapters import BaseAdapter

try:
    import k_spiffe as spiffe
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
except ImportError as exc:   # imported only when the gateway is on
    raise ImportError("the model gateway needs the 'k-spiffe' package") from exc

#: Placeholder origin: requests to it are carried by the gateway, never by DNS.
GATEWAY_URL = "https://gateway.invalid"
SA_TOKEN_PATH = spiffe.SA_TOKEN_PATH

_MAX_MESSAGE = 33 << 20   # the gateway caps a model response at 32 MiB
_RETRY_SECONDS = 120      # rides out a restart of the single-replica SPIRE agent


class GatewayError(requests.ConnectionError):
    """The gateway or the SPIRE agent could not be used."""


def _build_messages() -> dict[str, Any]:
    """Invoke's request and response messages, as the gateway defines them."""
    f = descriptor_pb2.FieldDescriptorProto
    fdp = descriptor_pb2.FileDescriptorProto(
        name="gateway.proto", package="gateway", syntax="proto3")
    for name, fields in {
        "InvokeRequest": [("tenant_id", f.TYPE_INT64), ("method", f.TYPE_STRING),
                          ("path", f.TYPE_STRING), ("body", f.TYPE_BYTES)],
        "InvokeResponse": [("status", f.TYPE_INT32), ("content_type", f.TYPE_STRING),
                           ("body", f.TYPE_BYTES)],
    }.items():
        msg = fdp.message_type.add(name=name)
        for number, (field, kind) in enumerate(fields, 1):
            msg.field.add(name=field, number=number, type=kind, label=f.LABEL_OPTIONAL)
    pool = descriptor_pool.DescriptorPool()
    pool.Add(fdp)
    return {m.name: message_factory.GetMessageClass(pool.FindMessageTypeByName(f"gateway.{m.name}"))
            for m in fdp.message_type}


_MESSAGES = _build_messages()


class GatewayClient:
    """Calls Invoke as this workload's SPIFFE identity. Connects on first use.

    `gateway_path` is the gateway's SPIFFE ID path in this pod's trust domain and
    `invoke_method` its full gRPC method name; both come from the cluster.
    """

    def __init__(self, address: str, spire_agent: str, gateway_path: str,
                 invoke_method: str, server_name: str = "") -> None:
        # Fail at config load, not at the first call.
        spiffe.split_address(address)
        if not gateway_path.startswith("/") or not invoke_method.startswith("/"):
            raise ValueError("gateway SPIFFE path and Invoke method must start with '/'")
        spiffe.parse_spiffe_id(f"spiffe://td{gateway_path}")
        self.address = address
        self.spire_agent = spire_agent
        self.gateway_path = gateway_path
        self.invoke_method = invoke_method
        self.server_name = server_name
        self._lock = threading.Lock()
        self._channel: spiffe.SpiffeChannel | None = None
        self._invoke: Any = None
        self._tenant_id = 0

    def _connect(self) -> Any:
        with self._lock:
            if self._invoke is None:
                try:
                    source = spiffe.X509Source(self.spire_agent, SA_TOKEN_PATH,
                                               timeout=_RETRY_SECONDS)
                except spiffe.SpiffeError as exc:
                    raise GatewayError(str(exc)) from exc
                # spiffe://<domain>/<tenant>/<cluster>/<component>; the gateway
                # requires the tenant to match the caller's SVID.
                spiffe_id = source.get_svid().spiffe_id
                try:
                    self._tenant_id = int(spiffe.parse_workload_id(spiffe_id).tenant)
                except ValueError:
                    source.close()
                    raise GatewayError(f"no tenant in SPIFFE ID {spiffe_id!r}") from None
                gateway_id = f"spiffe://{spiffe.parse_spiffe_id(spiffe_id)[0]}{self.gateway_path}"
                self._channel = spiffe.SpiffeChannel(
                    self.address, source, spiffe.authorize_id(gateway_id),
                    server_name=self.server_name,
                    options=[("grpc.max_receive_message_length", _MAX_MESSAGE)])
                self._invoke = self._channel.channel.unary_unary(
                    self.invoke_method,
                    request_serializer=_MESSAGES["InvokeRequest"].SerializeToString,
                    response_deserializer=_MESSAGES["InvokeResponse"].FromString)
            return self._invoke

    def invoke(self, method: str, path: str, body: bytes, timeout: float) -> Any:
        """Send one HTTP request to the model; returns status, content_type, body.

        Retried only while the gateway cannot be reached: Invoke is paid and not
        idempotent, so a call the gateway may have received is never resent.
        """
        import grpc

        call = self._connect()
        request = _MESSAGES["InvokeRequest"](
            tenant_id=self._tenant_id, method=method, path=path, body=body)
        try:
            return spiffe.retry(lambda: call(request, timeout=timeout),
                                self._channel.unreachable, seconds=_RETRY_SECONDS)
        except grpc.RpcError as exc:
            error = self._channel.last_error
            detail = (f"{type(error).__name__}: {error}"
                      if exc.code() is grpc.StatusCode.UNAVAILABLE and error else exc.details())
            message = f"gateway {self.address}: {exc.code().name}: {detail}"
            if exc.code() is grpc.StatusCode.DEADLINE_EXCEEDED:
                raise requests.Timeout(message) from exc
            raise GatewayError(message) from exc


class _GatewayAdapter(BaseAdapter):
    """`requests` transport through the gateway. Only method, path and body are
    sent, so headers (and any API key set by mistake) never leave the pod."""

    def __init__(self, client: GatewayClient) -> None:
        super().__init__()
        self.client = client

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if isinstance(timeout, tuple):
            timeout = timeout[1]
        body = request.body or b""
        reply = self.client.invoke(request.method, request.path_url,
                                   body.encode() if isinstance(body, str) else body,
                                   timeout or 300)
        response = requests.Response()
        response.status_code = reply.status
        response.headers["Content-Type"] = reply.content_type
        response._content = reply.body
        response.url = request.url
        response.request = request
        return response

    def close(self) -> None:
        pass


def gateway_session(client: GatewayClient) -> requests.Session:
    """A session that can reach the gateway and nothing else."""
    session = requests.Session()
    session.trust_env = False
    session.adapters.clear()
    session.mount(GATEWAY_URL + "/", _GatewayAdapter(client))
    return session
