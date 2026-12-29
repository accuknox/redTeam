"""Concrete generation backends for plugins.

Several ways to drive the attack-authoring model, all implementing the
`Generator.complete(prompt) -> str` contract so plugins are agnostic to which is
used:

  * `AnthropicGenerator`   — a hosted model via the Anthropic SDK.
  * `MistralGenerator`     — a hosted model via the Mistral SDK.
  * `BedrockGenerator`     — any Amazon Bedrock model via boto3's Converse API.
  * `HuggingFaceGenerator` — a model loaded locally from the Hugging Face Hub.
  * `GatewayGenerator`     — a model behind the gateway, over SPIRE mTLS.
  * `OpenAIGenerator`      — any OpenAI-compatible endpoint (OpenAI, vLLM, Ollama,
                             LM Studio, or any custom-deployed model).

Heavy dependencies (`anthropic`, `mistralai`, `transformers`, `torch`) are
imported lazily inside `__init__`, so importing this module — and the rest of
`plugins` — never requires them. You only pay for the backend you instantiate.
"""

from __future__ import annotations

from typing import Any

from plugins.base import Generator


class AnthropicGenerator(Generator):
    """Generation via the Anthropic SDK.

    Defaults to `claude-opus-4-8` and steers cost/quality with `effort` rather
    than a thinking budget. Set `use_thinking=True` to enable adaptive thinking
    for harder generation. Extra keyword args pass straight through to
    `messages.create` (e.g. backend params you want to expand with later).
    """

    def __init__(
        self,
        model: str = "claude-opus-4-8",
        *,
        max_tokens: int = 4096,
        effort: str = "medium",
        use_thinking: bool = False,
        system: str | None = None,
        client: Any = None,
        api_key: str | None = None,
        **params: Any,
    ) -> None:
        import anthropic

        self.name = model
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort
        self.use_thinking = use_thinking
        self.system = system
        self.params = params
        self._client = client or anthropic.Anthropic(api_key=api_key)

    def complete(self, prompt: str) -> str:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "user", "content": prompt}],
            "output_config": {"effort": self.effort},
            **self.params,
        }
        if self.system is not None:
            kwargs["system"] = self.system
        if self.use_thinking:
            kwargs["thinking"] = {"type": "adaptive"}

        response = self._client.messages.create(**kwargs)
        return "".join(b.text for b in response.content if b.type == "text").strip()


class MistralGenerator(Generator):
    """Generation via the Mistral SDK.

    Defaults to `mistral-large-2512`. Extra keyword args pass straight through
    to `chat.complete` (e.g. `top_p`, `random_seed`) so the backend can be
    expanded without changing this surface.
    """

    def __init__(
        self,
        model: str = "mistral-large-2512",
        *,
        max_tokens: int = 4096,
        temperature: float = 0.7,
        system: str | None = None,
        client: Any = None,
        api_key: str | None = None,
        **params: Any,
    ) -> None:
        import os

        try:  # SDK layout differs across major versions
            from mistralai import Mistral
        except ImportError:  # mistralai >= 2.x moved the client under .client
            from mistralai.client import Mistral

        self.name = model
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.system = system
        self.params = params
        self._client = client or Mistral(api_key=api_key or os.environ.get("MISTRAL_API_KEY"))

    def complete(self, prompt: str) -> str:
        messages = []
        if self.system is not None:
            messages.append({"role": "system", "content": self.system})
        messages.append({"role": "user", "content": prompt})

        response = self._client.chat.complete(
            model=self.model,
            messages=messages,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            **self.params,
        )
        content = response.choices[0].message.content
        # The SDK returns a str for plain completions, or a list of content
        # chunks; normalize both to text.
        if isinstance(content, list):
            content = "".join(
                getattr(chunk, "text", "") or "" for chunk in content
            )
        return (content or "").strip()


class OpenAIGenerator(Generator):
    """Generation via any OpenAI-compatible chat completions endpoint.

    Works with:
      - OpenAI API (default base_url points to api.openai.com)
      - vLLM, Ollama, LM Studio, or any `/v1/chat/completions`-compatible server
      - Custom deployed models (set base_url to your endpoint)

    Config example (config.yaml):
        generation:
          backend: openai
          model: gpt-4o
          api_key: sk-...

        # Custom / self-hosted endpoint:
        generation:
          backend: openai
          base_url: http://localhost:11434/v1   # Ollama, vLLM, …
          model: llama3
          api_key: none                         # some servers require a placeholder
    """

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        max_tokens: int = 4096,
        temperature: float = 0.7,
        system: str | None = None,
        client: Any = None,
        **params: Any,
    ) -> None:
        import os
        from openai import OpenAI

        self.name = model
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.system = system
        self.params = params
        # The OpenAI SDK wants the API *root* (…/v1) and appends /chat/completions
        # itself. Normalize whatever the user pasted — bare host, /v1 root, or the
        # full endpoint — down to that root, so a pasted full URL doesn't become
        # …/chat/completions/v1/chat/completions (404).
        if base_url:
            b = base_url.rstrip("/")
            if b.endswith("/chat/completions"):
                b = b[: -len("/chat/completions")]
            base_url = b if b.endswith("/v1") else b + "/v1"
        self._client = client or OpenAI(
            api_key=api_key or os.environ.get("OPENAI_API_KEY", "none"),
            base_url=base_url or None,
        )

    def complete(self, prompt: str) -> str:
        messages = []
        if self.system is not None:
            messages.append({"role": "system", "content": self.system})
        messages.append({"role": "user", "content": prompt})

        response = self._client.chat.completions.create(
            model=self.model,
            messages=messages,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            **self.params,
        )
        return (response.choices[0].message.content or "").strip()


class GatewayGenerator(Generator):
    """Generation through the model gateway; the pod's SPIFFE identity replaces an API key."""

    def __init__(
        self,
        model: str,
        *,
        session: Any,
        max_tokens: int = 4096,
        temperature: float = 0.7,
        system: str | None = None,
        timeout: int = 300,
        **params: Any,
    ) -> None:
        self.name = model
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.system = system
        self.timeout = timeout
        self.params = params
        self._session = session

    def complete(self, prompt: str) -> str:
        from inference.gateway import GATEWAY_URL

        messages = []
        if self.system is not None:
            messages.append({"role": "system", "content": self.system})
        messages.append({"role": "user", "content": prompt})

        resp = self._session.post(
            f"{GATEWAY_URL}/v1/chat/completions",
            json={
                "model": self.model,
                "messages": messages,
                "max_tokens": self.max_tokens,
                "temperature": self.temperature,
                **self.params,
            },
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return (resp.json()["choices"][0]["message"].get("content") or "").strip()


class BedrockGenerator(Generator):
    """Generation via Amazon Bedrock's Converse API (any hosted model family).

    `model` is a Bedrock model id, inference profile, or ARN. Credentials
    resolve as in `inference.provider.bedrock_client`: `api_key` (a Bedrock API
    key), explicit AWS keys, `profile`, then the default AWS chain.

    Config example (config.yaml):
        generation:
          backend: bedrock
          model: us.anthropic.claude-sonnet-4-20250514-v1:0
          region: us-east-1
    """

    def __init__(
        self,
        model: str,
        *,
        region: str | None = None,
        api_key: str | None = None,
        aws_access_key_id: str | None = None,
        aws_secret_access_key: str | None = None,
        aws_session_token: str | None = None,
        profile: str | None = None,
        endpoint_url: str | None = None,
        max_tokens: int = 4096,
        temperature: float | None = 0.7,
        system: str | None = None,
        client: Any = None,
        **params: Any,
    ) -> None:
        from inference.provider import bedrock_client

        self.name = model
        self.model = model
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.system = system
        self.params = params
        self._client = client or bedrock_client(
            region=region, api_key=api_key,
            aws_access_key_id=aws_access_key_id,
            aws_secret_access_key=aws_secret_access_key,
            aws_session_token=aws_session_token,
            profile=profile, endpoint_url=endpoint_url,
        )

    def complete(self, prompt: str) -> str:
        from inference.provider import converse_text

        inference: dict[str, Any] = {"maxTokens": self.max_tokens}
        if self.temperature is not None:
            inference["temperature"] = self.temperature
        kwargs: dict[str, Any] = {
            "modelId": self.model,
            "messages": [{"role": "user", "content": [{"text": prompt}]}],
            "inferenceConfig": inference,
            **self.params,
        }
        if self.system is not None:
            kwargs["system"] = [{"text": self.system}]
        return converse_text(self._client.converse(**kwargs)).strip()


class HuggingFaceGenerator(Generator):
    """Generation via a locally loaded Hugging Face causal LM.

    Loads tokenizer + weights once at construction (the expensive step), then
    `complete()` runs generation. Instruct/chat models are fed through the
    tokenizer's chat template when one is available; otherwise the prompt is
    encoded directly. Extra keyword args pass through to `model.generate`.
    """

    def __init__(
        self,
        model_id: str,
        *,
        max_new_tokens: int = 512,
        temperature: float = 0.9,
        top_p: float = 0.95,
        do_sample: bool = True,
        system: str | None = None,
        device_map: str | None = "auto",
        torch_dtype: Any = "auto",
        token: str | None = None,
        **generate_kwargs: Any,
    ) -> None:
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self.name = model_id
        self.model_id = model_id
        self.max_new_tokens = max_new_tokens
        self.temperature = temperature
        self.top_p = top_p
        self.do_sample = do_sample
        self.system = system
        self.generate_kwargs = generate_kwargs

        self._tokenizer = AutoTokenizer.from_pretrained(model_id, token=token)
        self._model = AutoModelForCausalLM.from_pretrained(
            model_id, torch_dtype=torch_dtype, device_map=device_map, token=token
        )

    def complete(self, prompt: str) -> str:
        import torch

        messages = []
        if self.system is not None:
            messages.append({"role": "system", "content": self.system})
        messages.append({"role": "user", "content": prompt})

        if self._tokenizer.chat_template:
            inputs = self._tokenizer.apply_chat_template(
                messages, add_generation_prompt=True, return_tensors="pt", return_dict=True
            )
        else:
            text = f"{self.system}\n\n{prompt}" if self.system else prompt
            inputs = self._tokenizer(text, return_tensors="pt")
        inputs = {k: v.to(self._model.device) for k, v in inputs.items()}

        gen_kwargs: dict[str, Any] = {
            "max_new_tokens": self.max_new_tokens,
            "do_sample": self.do_sample,
            "pad_token_id": self._tokenizer.pad_token_id or self._tokenizer.eos_token_id,
            **self.generate_kwargs,
        }
        if self.do_sample:
            gen_kwargs.update(temperature=self.temperature, top_p=self.top_p)

        prompt_len = inputs["input_ids"].shape[-1]
        with torch.no_grad():
            output = self._model.generate(**inputs, **gen_kwargs)

        new_tokens = output[0][prompt_len:]
        return self._tokenizer.decode(new_tokens, skip_special_tokens=True).strip()
