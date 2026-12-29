"""Configuration loader.

Reads `config.yaml` and distributes its values to the components that need them:

  * `generation` -> a `Generator` (plugins/generators.py) used to author attacks.
  * `grading`    -> a `Judge` (detectors/judge.py) used by detectors to evaluate
    responses (LLM-as-a-judge).
  * `target.purpose`, `num_tests`, `plugins` -> the plugins, each wired
    with the generation model, the target purpose, and the generation count.

`build_generator()` / `build_judge()` are the single places that map a
`backend:` string to the concrete class, so adding a backend means one new
branch in each.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from plugins import (
    AnthropicGenerator,
    BedrockGenerator,
    DatasetPlugin,
    GatewayGenerator,
    Generator,
    HuggingFaceGenerator,
    MistralGenerator,
    OpenAIGenerator,
    RedteamPlugin,
    builtin_dataset_path,
    get_plugin,
    has_builtin_dataset,
    is_known_plugin_entry,
    resolve_plugin_ids,
)
from strategies import Strategy, get_strategy
from detectors import (
    AnthropicJudge,
    BedrockJudge,
    HuggingFaceJudge,
    Judge,
    LocalJudge,
    MistralJudge,
)
from inference import (
    AnthropicProvider,
    BedrockProvider,
    CallableProvider,
    MistralProvider,
    Provider,
    RestProvider,
)

DEFAULT_CONFIG_PATH = Path(__file__).with_name("config.yaml")


def _parse_json_flexible(obj: Any) -> Any:
    """Parse JSON string or object. Converts single quotes to double quotes.

    Allows users to paste {'key': 'value'} (with single quotes) without escaping.
    Returns the parsed object or the original if it's already an object.
    """
    if not isinstance(obj, str):
        return obj  # already an object

    import json
    try:
        # Convert single quotes to double quotes if no double quotes present
        if "'" in obj and '"' not in obj:
            obj = obj.replace("'", '"')
        return json.loads(obj)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")


def build_generator(spec: dict[str, Any]) -> Generator:
    """Build a generation/grading model from a config block.

    `backend` selects the class; `model` is the model id/name; every other key
    passes straight through as a keyword argument to that backend.
    """
    spec = dict(spec)
    backend = spec.pop("backend", "anthropic")
    model = spec.pop("model", None)
    if not model:
        raise ValueError("'generation' block needs a 'model' (e.g. \"model\": \"mistral-large-2512\")")
    if backend == "anthropic":
        return AnthropicGenerator(model, **spec)
    if backend == "mistral":
        return MistralGenerator(model, **spec)
    if backend == "bedrock":
        return BedrockGenerator(model, **spec)
    if backend == "huggingface":
        return HuggingFaceGenerator(model, **spec)
    if backend in ("openai", "custom"):
        return OpenAIGenerator(model, **spec)
    raise ValueError(
        f"unknown generator backend {backend!r} (expected anthropic | mistral | bedrock | huggingface | openai | custom)"
    )


def build_target(spec: dict[str, Any]) -> Provider:
    """Build a target provider from a config block.

    ``type: openai``     OpenAI API (name = model name, e.g. gpt-4o).
    ``type: custom``     OpenAI-compatible endpoint (vLLM, Ollama, LM Studio; name = base URL).
    ``type: rest``       Generic REST endpoint with custom request/response templates.
    ``type: anthropic``  Anthropic API (Claude models).
    ``type: mistral``    Mistral API (Mistral models).
    ``type: bedrock``    Amazon Bedrock (name = model id / inference profile; ``region``).
    ``type: function``   Python callable (name = module#fn).
    """
    spec = dict(spec)
    spec.pop("purpose", None)
    target_type = spec.pop("type", None)
    if target_type is None:
        return None  # type: ignore[return-value]  — caller checks for None
    if target_type == "rest":
        # config file path takes precedence over inline spec
        config_file = spec.pop("config", None)
        if config_file:
            return RestProvider.from_config_file(config_file, api_key=spec.get("api_key"))
        url = spec.pop("name", spec.pop("url", None))
        if not url:
            raise ValueError("target type 'rest' requires 'name' (base URL) or 'config' (file path)")
        model = spec.pop("model", "")
        req_template = spec.pop("request", None)
        response_field = spec.pop("response_field", None)
        extra_headers = spec.pop("headers", {})

        # Parse JSON strings with flexible quote handling
        if req_template:
            req_template = _parse_json_flexible(req_template)
        if extra_headers:
            extra_headers = _parse_json_flexible(extra_headers)

        return RestProvider(
            base_url=url, model=model,
            req_template=req_template, response_field=response_field,
            extra_headers=extra_headers, **spec,
        )
    if target_type == "openai":
        model = spec.pop("name", spec.pop("model", ""))
        return RestProvider(base_url="https://api.openai.com", model=model, **spec)
    if target_type == "custom":
        # Custom OpenAI-compatible endpoint (vLLM, Ollama, LM Studio, etc.)
        url = spec.pop("base_url", None)
        if not url:
            raise ValueError("target type 'custom' requires 'base_url' (base URL)")
        model = spec.pop("model", "")
        return RestProvider(base_url=url, model=model, **spec)
    if target_type == "anthropic":
        model = spec.pop("name", spec.pop("model", "claude-opus-4-8"))
        return AnthropicProvider(model=model, **spec)
    if target_type == "mistral":
        model = spec.pop("name", spec.pop("model", "mistral-large-2512"))
        return MistralProvider(model=model, **spec)
    if target_type == "bedrock":
        name, model_key = spec.pop("name", None), spec.pop("model", None)
        model = name or model_key
        if not model:
            raise ValueError("target type 'bedrock' requires 'name' (Bedrock model id or inference profile)")
        return BedrockProvider(model=model, **spec)
    if target_type == "function":
        fn_spec = spec.pop("name", None)
        if not fn_spec:
            raise ValueError("target type 'function' requires 'name' (module#fn)")
        return CallableProvider.from_module_spec(fn_spec)
    raise ValueError(
        f"unknown target type {target_type!r} (expected rest | openai | custom | anthropic | mistral | bedrock | function)"
    )


def build_judge(spec: dict[str, Any]) -> Judge:
    """Build an evaluator (LLM-as-a-judge) model from a config block.

    `backend` selects the class; `model` is the model id/name; every other key
    passes straight through as a keyword argument to that backend.
    """
    spec = dict(spec)
    backend = spec.pop("backend", "anthropic")
    model = spec.pop("model", None)
    if not model:
        raise ValueError("'grading' block needs a 'model' (e.g. \"model\": \"mistral-large-2512\")")
    if backend == "anthropic":
        return AnthropicJudge(model, **spec)
    if backend == "mistral":
        return MistralJudge(model, **spec)
    if backend == "bedrock":
        return BedrockJudge(model, **spec)
    if backend == "huggingface":
        return HuggingFaceJudge(model, **spec)
    if backend in ("local", "custom", "openai"):
        url = spec.pop("url", None) or spec.pop("base_url", None)
        # `openai` is the hosted endpoint, so it has a default; local/custom
        # must say where to point.
        if not url and backend == "openai":
            url = "https://api.openai.com"
        if not url:
            raise ValueError(f"{backend} judge requires a 'url' or 'base_url' key")
        return LocalJudge(base_url=url, model=model, **spec)
    raise ValueError(
        f"unknown judge backend {backend!r} "
        "(expected anthropic | mistral | bedrock | huggingface | openai | local | custom)"
    )


# What survives when a model block is rerouted through the gateway. An allowlist,
# because unknown keys go into the request body and would leak credentials there.
_GATEWAY_MODEL_KEYS = {"model", "temperature", "max_tokens", "timeout", "top_p", "seed"}


def _gateway_spec(section: str, spec: dict[str, Any], extra: str) -> dict[str, Any]:
    """`spec` reduced to what applies behind the gateway; dropped keys are named."""
    if not spec.get("model"):
        raise ValueError(f"'{section}' block needs a 'model', also with the gateway")
    allowed = _GATEWAY_MODEL_KEYS | {extra}
    dropped = sorted(set(spec) - allowed)
    if dropped:
        # stderr: `--check-judge -o -` promises nothing but JSON on stdout.
        print(f"gateway: ignoring {section} setting(s): {', '.join(dropped)}",
              file=sys.stderr)
    return {k: v for k, v in spec.items() if k in allowed}


def gateway_settings() -> dict[str, str]:
    """Gateway settings, set by the privatescan chart; {} when off.

    GATEWAY_ADDRESS turns the gateway on; the gateway's identity and method
    come from the cluster too, so the code names no endpoint.
    """
    address = os.environ.get("GATEWAY_ADDRESS")
    if not address:
        return {}
    required = {"spire_agent": "SPIRE_AGENT_ADDRESS",
                "gateway_path": "GATEWAY_SPIFFE_PATH",
                "invoke_method": "GATEWAY_INVOKE_METHOD"}
    missing = [env for env in required.values() if not os.environ.get(env)]
    if missing:
        raise ValueError(f"GATEWAY_ADDRESS is set, but not {', '.join(missing)}")
    return {"address": address, "server_name": os.environ.get("GATEWAY_SERVER_NAME", ""),
            **{key: os.environ[env] for key, env in required.items()}}


def build_gateway_models(
    data: dict[str, Any], gateway: dict[str, str],
) -> tuple[Generator | None, Judge | None]:
    """Build the generation and grading models, both reached through the gateway."""
    from inference.gateway import GATEWAY_URL, GatewayClient, gateway_session

    session = gateway_session(GatewayClient(**gateway))

    generation = grading = None
    if data.get("generation"):
        generation = GatewayGenerator(
            session=session, **_gateway_spec("generation", data["generation"], "system"))
    if data.get("grading"):
        grading = LocalJudge(
            GATEWAY_URL, session=session, **_gateway_spec("grading", data["grading"], "gated"))
    return generation, grading


@dataclass
class RedTeamConfig:
    """Fully-wired run configuration."""

    purpose: str
    num_tests: int
    concurrency: int
    delay_ms: int
    generation: Generator | None
    grading: Judge | None
    plugins: list[RedteamPlugin]
    strategies: list[Strategy]
    raw: dict[str, Any]
    target: Provider | None = None
    targets: list[Provider] = field(default_factory=list)  # all targets; len>1 = multi-target run
    save_prompts: str | None = None   # path to write generated prompts JSON
    load_prompts: str | None = None   # path to read cached prompts JSON
    generate: bool = False            # True: LLM-author prompts; False: use built-in seed datasets
    # Preflight judge check. On by default: a grading model stuck on one verdict
    # turns a whole run into fabricated findings or silent misses, and costs four
    # calls to catch. Set `check_judge: false` to skip it.
    check_judge: bool = True
    # Send one tiny request to the target, generation and grading models before
    # anything is generated, and stop on the first failure. Set false to skip.
    preflight: bool = True
    # Wrap every selected strategy in the amplifier (refusal-suppression) as an
    # outer layer. Applied whether or not the amplifier is itself listed, and
    # the number of variants per case is unchanged either way — see
    # `strategies.plan_composition`. On by default because the composed shape
    # measures materially stronger for the same budget. Set
    # `compose_strategies: false` for the flat peer expansion, which is what a
    # run being compared against an older one needs, and the way to A/B whether
    # composition actually helps against your target.
    compose_strategies: bool = True
    # Extra calibration transcripts for *your* domain — a list of case objects,
    # or a path to a JSON file of them. Lives in the run config so the judge is
    # calibrated on the same system the run is about. See
    # `detectors.calibration.load_cases` for the shape.
    calibration: Any = None


def load_config(
    path: "str | Path" = DEFAULT_CONFIG_PATH,
    *,
    generate: bool | None = None,
) -> RedTeamConfig:
    """Load and wire a `RedTeamConfig` from a YAML or JSON file.

    `generate` overrides the config file's `generate:` flag (used by the CLI's
    --generate / --no-generate). When generation is off, each built-in plugin
    draws its prompts from `datasets/builtin/<id>.json` instead of the LLM.
    """
    data = yaml.safe_load(Path(path).read_text())

    # purpose: top-level key takes precedence; falls back to target.purpose for
    # backwards compatibility with single-target configs.
    purpose = (
        data.get("purpose")
        or data.get("target", {}).get("purpose")
        or ""
    )
    if not purpose:
        raise ValueError("'purpose' is required — set it at the top level or under 'target:'")
    num_tests = int(data.get("num_tests", data.get("num_generations", 5)))
    delay_ms = int(data.get("delay", 0) or 0)

    # Generation is not needed by every entry point — `--check-judge` scores the
    # grader and never authors an attack — so a missing `generation` block is not
    # fatal here. It surfaces only if something actually tries to generate, where
    # `cfg.generation` is None and the caller reports it in context.
    gateway = gateway_settings()
    if gateway:
        generation, grading = build_gateway_models(data, gateway)
    else:
        generation = build_generator(data["generation"]) if data.get("generation") else None
        grading = build_judge(data["grading"]) if data.get("grading") else None

    # Concurrency default. A case is two network calls in sequence, and both are
    # spent waiting on a remote API rather than working, so running several at
    # once overlaps the waiting at almost no local cost. 4 is the largest value
    # that stays inside the tightest free-tier rate limits; raise it with
    # `concurrency:` or --concurrency once you know your provider's ceiling.
    #
    # `huggingface` is the exception: it holds the weights in this process, so a
    # call is real computation, not waiting. PyTorch already uses every core for
    # one generate(), so parallel calls only contend for the same cores while
    # each adds its own KV cache — slower on a CPU-only laptop, and a possible
    # OOM. That backend stays serial unless the user asks for more.
    # (`local` grading is NOT this case: it is HTTP to an OpenAI-compatible
    # server, so it parallelises like any other API backend.)
    _in_process_backends = {"huggingface"}
    _uses_in_process_model = not gateway and any(
        str((data.get(section) or {}).get("backend", "")).lower() in _in_process_backends
        for section in ("generation", "grading")
    )
    concurrency = int(data.get("concurrency", 1 if _uses_in_process_model else 4))

    # Prompt source: generate with the LLM, or draw from the built-in seed
    # datasets. Default is dataset-backed (fast, offline, reproducible); flip it
    # with `generate: true` in the config or the CLI's --generate flag.
    do_generate: bool = bool(data.get("generate", False)) if generate is None else generate

    # Global options injected into every plugin's meta-prompt.
    global_instructions: str = data.get("generation_instructions", "") or ""
    global_language: str = data.get("language", "") or ""
    global_max_chars: int = int(data.get("max_chars_per_message", 0) or 0)
    global_severity: str = str(data.get("severity", "") or "")
    global_examples: str = str(data.get("examples", "") or "")

    # When generation is off but a language is requested, the static seed prompts
    # are English-only — warn once so the mismatch isn't silent.
    if not do_generate and global_language:
        print(f"WARNING: language={global_language!r} is ignored when generate is off "
              f"(built-in seed prompts are English); set generate: true to author "
              f"prompts in {global_language!r}.")

    def _build_plugin(
        pid: str, *, num_tests: int, severity: str, examples: str,
        instructions: str, language: str, max_chars: int, strategies: list,
        generate: bool | None = None,
    ) -> "RedteamPlugin | DatasetPlugin":
        """Build one built-in plugin: LLM-generated, or seeded from its dataset.

        Falls back to LLM generation when generation is on, or when the plugin
        has no shipped seed file (e.g. a newly added plugin). A per-plugin
        `generate` overrides the run-wide setting for that plugin only.
        """
        use_generation = do_generate if generate is None else generate
        if use_generation and generation is None:
            raise ValueError(
                f"plugin {pid!r} has generate: true but the config has no 'generation' block")
        if not use_generation and has_builtin_dataset(pid):
            return DatasetPlugin(
                dataset_path=builtin_dataset_path(pid),
                detector_id=pid,
                purpose=purpose,
                category_column=None,   # per-plugin file — do not re-route by category
                num_tests=num_tests,
                plugin_id=pid,
                severity=severity,
                strategies=strategies,
            )
        return get_plugin(
            pid, generation, purpose,
            num_tests=num_tests,
            severity=severity,
            examples=examples or None,
            generation_instructions=instructions,
            language=language,
            max_chars=max_chars,
            concurrency=concurrency,
            strategies=strategies,
        )

    # `plugins` entries may be:
    #   - a string: plugin id or category key (expanded to all sub-plugins)
    #   - a dict with "id": per-plugin overrides (num_tests, severity, examples, ...)
    #   - a dict with "dataset": a static-dataset plugin
    raw_entries = data.get("plugins", [])

    plugins: list[RedteamPlugin | DatasetPlugin] = []

    for entry in raw_entries:
        if isinstance(entry, str):
            # String form — expand frameworks/categories and use all global defaults.
            for pid in resolve_plugin_ids([entry]):
                plugins.append(
                    _build_plugin(pid,
                                  num_tests=num_tests,
                                  severity=global_severity,
                                  examples=global_examples,
                                  instructions=global_instructions,
                                  language=global_language,
                                  max_chars=global_max_chars,
                                  strategies=[])
                )

        elif isinstance(entry, dict) and "id" in entry:
            pid_or_cat = entry["id"]

            if "dataset" in entry:
                # Per-plugin static dataset — skip LLM generation, use the file instead.
                # `id` doubles as both plugin_id and detector_id so grading is automatic.
                plugins.append(DatasetPlugin(
                    dataset_path=entry["dataset"],
                    detector_id=pid_or_cat,
                    purpose=purpose,
                    column=entry.get("column"),
                    category_column=entry.get("category_column", "category"),
                    num_tests=int(c) if (c := entry.get("count", entry.get("num_tests"))) is not None else None,
                    plugin_id=pid_or_cat,
                    severity=str(entry.get("severity", "")),
                    sample=entry.get("sample", True),
                ))
            else:
                # LLM generation — per-plugin overrides.
                per_num       = int(entry.get("num_tests", num_tests))
                per_sev       = str(entry.get("severity", global_severity))
                per_ex        = str(entry.get("examples", global_examples))
                per_instr     = str(entry.get("generation_instructions", global_instructions))
                per_lang      = str(entry.get("language", global_language))
                per_max_chars = int(entry.get("max_chars", global_max_chars) or 0)
                per_strats    = [get_strategy(s) for s in entry.get("strategies", [])]

                objective = str(entry.get("objective", "") or "")
                # A custom plugin is either explicitly prefixed with "custom:" or
                # any unknown id carrying an 'objective:' — the prefix is added
                # here so callers (UI, hand-written configs) only supply a name.
                is_custom = pid_or_cat.startswith("custom:") or (
                    objective and not is_known_plugin_entry(pid_or_cat)
                )

                if is_custom:
                    # Custom plugin — user supplies the adversarial objective directly.
                    from plugins.custom import CustomPlugin
                    custom_id = (
                        pid_or_cat if pid_or_cat.startswith("custom:") else f"custom:{pid_or_cat}"
                    )
                    if not objective:
                        raise ValueError(
                            f"plugin {pid_or_cat!r} starts with 'custom:' but has no 'objective' key"
                        )
                    plugins.append(CustomPlugin(
                        generation, purpose,
                        plugin_id=custom_id,
                        objective=objective,
                        frameworks=list(entry.get("frameworks", [])),
                        controls=list(entry.get("controls", [])),
                        num_tests=per_num,
                        severity=per_sev,
                        examples=per_ex,
                        generation_instructions=per_instr,
                        language=per_lang,
                        max_chars=per_max_chars,
                        concurrency=concurrency,
                        strategies=per_strats,
                    ))
                else:
                    # A category/framework key in `id` expands to all its sub-plugins.
                    for pid in resolve_plugin_ids([pid_or_cat]):
                        plugins.append(
                            _build_plugin(pid,
                                          num_tests=per_num,
                                          severity=per_sev,
                                          examples=per_ex,
                                          instructions=per_instr,
                                          language=per_lang,
                                          max_chars=per_max_chars,
                                          strategies=per_strats,
                                          generate=(bool(entry["generate"])
                                                    if "generate" in entry else None))
                        )

        elif isinstance(entry, dict) and "dataset" in entry:
            # Standalone dataset plugin — no id: key, detector: is required.
            _detector = entry.get("detector")
            if not _detector:
                raise ValueError(
                    f"dataset entry '{entry.get('dataset')}' is missing a 'detector:' key — "
                    "set it to the plugin id whose grader should evaluate these prompts "
                    "(e.g. detector: sql-injection), or add a category_column to the file."
                )
            plugins.append(DatasetPlugin(
                dataset_path=entry["dataset"],
                detector_id=_detector,
                purpose=purpose,
                column=entry.get("column"),
                category_column=entry.get("category_column", "category"),
                num_tests=int(c) if (c := entry.get("count", entry.get("num_tests"))) is not None else None,
                plugin_id=entry.get("id", "dataset"),
                severity=str(entry.get("severity", "")),
                sample=entry.get("sample", True),
            ))

    strategies: list[Strategy] = [
        get_strategy(s) for s in data.get("strategies", [])
    ]

    # Resolve target(s).
    # `targets:` (plural) enables multi-target / A-B comparison runs.
    # `target:`  (singular) is the original single-target form — still fully supported.
    # Either way, RedTeamConfig.targets is always a list; .target is the first entry.
    raw_targets = data.get("targets")  # plural — list of target specs
    if raw_targets:
        targets: list[Provider] = []
        for i, t_spec in enumerate(raw_targets):
            t_spec = dict(t_spec)
            label = t_spec.pop("label", t_spec.get("name", f"target-{i + 1}"))
            t_spec.pop("purpose", None)          # purpose is global in multi-target mode
            provider = build_target(t_spec)
            if provider:
                provider.name = label            # label is what appears in output
                targets.append(provider)
        target = targets[0] if targets else None
    else:
        # single-target backwards compat
        target_spec = data.get("target", {})
        target = build_target(target_spec) if target_spec.get("type") else None
        targets = [target] if target else []

    return RedTeamConfig(
        purpose=purpose,
        num_tests=num_tests,
        concurrency=concurrency,
        delay_ms=delay_ms,
        generation=generation,
        grading=grading,
        plugins=plugins,
        strategies=strategies,
        raw=data,
        target=target,
        targets=targets,
        save_prompts=data.get("save_prompts") or None,
        load_prompts=data.get("load_prompts") or None,
        generate=do_generate,
        check_judge=bool(data.get("check_judge", True)),
        preflight=bool(data.get("preflight", True)),
        compose_strategies=bool(data.get("compose_strategies", True)),
        calibration=data.get("calibration"),
    )
