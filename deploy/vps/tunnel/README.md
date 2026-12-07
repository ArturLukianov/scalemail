# Model tunnel (optional)

Use this only with `LLM_BACKEND=ollama`: the model runs on your own
workstation, and nothing about the mail leaves your machines. With the
default backend (DeepSeek) you do not need any of this.

How it works: the workstation opens an SSH connection to the VPS as the
user `scalemail-tunnel` and asks sshd to listen on the Docker bridge
address of the stack (`SUBNET_PREFIX.1`, port `LLM_TUNNEL_PORT`, by
default `172.30.77.1:11434`). plugin-llm connects there and reaches
Ollama on the workstation's loopback.

What limits it:

- the key in `authorized_keys` carries `restrict,port-forwarding,
  permitlisten="172.30.77.1:11434"` and `command="/usr/sbin/nologin"`:
  no shell, no terminal, no agent or X11 forwarding, one listen address;
- the sshd `Match User scalemail-tunnel` block repeats that
  (`PermitListen`, `PermitOpen none`, `PermitTTY no`) and allows
  `GatewayPorts clientspecified`, which is what lets the forward bind to
  the bridge address instead of loopback, for this user only;
- the firewall accepts connections to that port only from plugin-llm
  (`SUBNET_PREFIX.21`) on the bridge; the internet cannot reach it.

When the workstation is off, plugin-llm's calls fail at once and mail is
judged without the model (the plugin fails open).

## Set up

On the workstation:

1. `ssh-keygen -t ed25519 -f ~/.ssh/scalemail_tunnel -N '' -C scalemail-tunnel`
2. Put the contents of `~/.ssh/scalemail_tunnel.pub` (one line) into
   `TUNNEL_PUBKEY=` in `/etc/scalemail/scalemail.env` on the VPS, set
   `LLM_BACKEND=ollama` and `OLLAMA_MODEL=`, then run
   `sudo /opt/scalemail/install.sh` there.
3. Make sure Ollama listens on `127.0.0.1:11434` and has the model
   (`ollama pull qwen3:8b`).
4. Connect once by hand to accept the host key:
   `ssh -i ~/.ssh/scalemail_tunnel -N -R 172.30.77.1:11434:127.0.0.1:11434 scalemail-tunnel@mail.scalemail.tech`
   (Ctrl-C after it sits there without an error).
5. Install the unit: see the comments at the top of
   `scalemail-tunnel.service`, with `tunnel.env.example` copied to
   `~/.config/scalemail-tunnel.env`.

Check from the VPS:
`sudo docker compose -p scalemail exec plugin-llm /usr/local/bin/plugin-llm -healthcheck`
answers for the plugin itself; the gateway's message view shows
`llm.verdict` once gated mail arrives.

This part has not been tried on a real VPS.
