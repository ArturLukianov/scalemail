# plugin-llm: the LLM analyzer

A remote gateway plugin (`cmd/plugin-llm`, code in `internal/plugins/llm`)
that asks a language model whether a message is phishing or fraud. The
gateway reaches it over gRPC at `plugin-llm:9000` on the mail network; it
publishes no ports. Configuration: `config.example.yaml` in this directory,
mounted at `/etc/scalemail/plugin-llm.yaml`.

Backends, tried in the order given by `order` or `PLUGIN_LLM_ORDER`:

| Name | What | Key |
|---|---|---|
| `fake` | keyword answers, no model | none |
| `local` | Ollama's OpenAI-compatible API, `qwen3:8b` | none |
| `deepseek` | DeepSeek API, `deepseek-flash` | `DEEPSEEK_API_KEY` |

A backend whose key variable is empty is skipped with a warning.

## In the lab

`make lab-up` starts `plugin-llm` with the fake backend, and
`lab/gateway.yaml` enables the `llm` entry. The gateway only calls it for
messages that other plugins scored between 3 and 19 (`when`), so with no
other plugin enabled it does not run.

### Pointing the lab at Ollama on the host

1. Install Ollama on the host and pull a model:

   ```sh
   ollama pull qwen3:8b
   ```

2. Ollama listens on 127.0.0.1 by default, which containers cannot reach.
   Make it listen on the Docker bridge as well. With systemd:

   ```sh
   sudo systemctl edit ollama
   # [Service]
   # Environment="OLLAMA_HOST=0.0.0.0:11434"
   sudo systemctl restart ollama
   ```

   `0.0.0.0` also exposes Ollama to your LAN; if that matters, block port
   11434 in the host firewall for everything except the Docker networks
   (`10.77.0.0/24` and `172.16.0.0/12`), or set `OLLAMA_HOST` to the
   address of `docker0` (`ip -4 addr show docker0`, usually `172.17.0.1`).

3. Check from a container on the lab network (`partner` has curl;
   `plugin-llm` has no shell, and only it maps `host.docker.internal`, so
   use the `docker0` address here):

   ```sh
   lab/dc exec partner curl -s http://172.17.0.1:11434/v1/models
   ```

4. Start the lab with the local model first and the fake as fallback:

   ```sh
   PLUGIN_LLM_ORDER=local,fake make lab-up
   lab/dc logs plugin-llm      # "backends":["local=qwen3:8b","fake=fake/keywords"]
   ```

   Another model: change `model` of the `local` backend in
   `config.example.yaml` and `lab/dc restart plugin-llm`. A small model on a
   CPU may need more than the 15 s backend `timeout` and the gateway's 20 s
   plugin `timeout` in `lab/gateway.yaml`.

### DeepSeek

```sh
export DEEPSEEK_API_KEY=sk-...        # never commit it
PLUGIN_LLM_ORDER=local,deepseek make lab-up   # or deepseek,local
```

The prices in `config.example.yaml` were checked on 2026-12-06 and must be
reviewed before relying on `cost_usd`.

## In deployment

The model runs on another machine. Open an SSH reverse tunnel from that
machine to the server so that Ollama appears on the server's Docker bridge:

```sh
# on the GPU machine; the server needs "GatewayPorts clientspecified" in sshd_config
ssh -N -R 172.17.0.1:11434:127.0.0.1:11434 user@server
```

and keep `base_url: http://host.docker.internal:11434/v1`. If the tunnel is
down, `local` fails quickly and the next backend in the order is asked.

## What the plugin reports

Findings `LLM-PHISHING`, `LLM-FRAUD`, `LLM-SUSPICIOUS` (score =
round(score for the verdict x confidence)), `LLM-INJECTION-ATTEMPT`
(pattern check, before the model); annotations `llm.model`, `llm.verdict`,
`llm.confidence`; metrics `tokens_in`, `tokens_out`, `cost_usd`,
`latency_ms`, `cache_hit`, `queue_ms`.

To try a real model without the lab:

```sh
SCALEMAIL_OLLAMA_URL=http://127.0.0.1:11434/v1 SCALEMAIL_OLLAMA_MODEL=qwen3:8b \
  go test -run TestOllamaLive -v ./internal/plugins/llm/
```
