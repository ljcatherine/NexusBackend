<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/hero-light.svg">
  <img src="assets/readme/hero-light.svg" alt="NexusBackend: The owner-only backend behind every Nexus app · Go, Workers, Python">
</picture>

# NexusBackend

[![Gateway](https://img.shields.io/badge/gateway-Go-0B1430?style=flat-square&logo=go&logoColor=7CE8CA&labelColor=070C18)](gateway) [![Worker](https://img.shields.io/badge/worker-Cloudflare-0B1430?style=flat-square&logo=cloudflare&logoColor=F38020&labelColor=070C18)](cloudflare) [![Orchestrator](https://img.shields.io/badge/orchestrator-Python-0B1430?style=flat-square&logo=python&logoColor=9CBCFF&labelColor=070C18)](agent-orchestrator) [![Host](https://img.shields.io/badge/host-Debian-0B1430?style=flat-square&logo=debian&logoColor=E9EDF7&labelColor=070C18)](https://nexus.liamjc.dev/docs/backend/debian/) [![Nexus](https://img.shields.io/badge/part%20of-Nexus-0B1430?style=flat-square&labelColor=070C18)](https://github.com/ljcatherine/Nexus)

**The owner-only backend behind every Nexus app.**<br>
An authenticated AI and SSH gateway, the Cloudflare Worker in front of it, an agent orchestrator and a read-only workspace bridge. Nothing listens publicly.

[**Setup guide**](https://nexus.liamjc.dev/docs/backend/debian/) ·
[Cloudflare](https://nexus.liamjc.dev/docs/backend/cloudflare/) ·
[Gateway reference](docs/GATEWAY.md) ·
[API](gateway/openapi.yaml) ·
[Restricted commands](docs/integrations/RESTRICTED-COMMANDS.md) ·
[Security](SECURITY.md)

</div>

---

## Highlights

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/highlights-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/highlights-light.svg">
  <img src="assets/readme/highlights-light.svg" alt="NexusBackend at a glance: 3 checks per request; 0 inbound ports; :8787 gateway; 1 owner.">
</picture>

- **3 independent checks** on every request: Cloudflare Access, the Worker, then the gateway.
- **0 inbound ports:** the tunnel is outbound-only, so the server opens none.
- **Loopback only:** the gateway, orchestrator, workspace agent and panel bind to `127.0.0.1`.
- **Secrets stay on the server.**

## How it fits together

```mermaid
flowchart LR
    subgraph Apps
        I["📱 NexusiOS"]
        D["🖥️ Nexus Desktop"]
        O["🌐 Nexus Online"]
    end

    subgraph CF["Cloudflare"]
        A["Access<br/>owner-only sign-in"]
        W["nexus-gateway Worker<br/>fixed routes"]
        M["minecraft.* hostname<br/>panel only"]
    end

    subgraph DEB["Debian · loopback only"]
        T["cloudflared tunnel"]
        G["Gateway :8787"]
        OR["Orchestrator :8897"]
        WA["Workspace agent :8896"]
        P["Minecraft panel :8080"]
    end

    AI["PS5 · NexusAI"]
    H["SSH targets"]

    I & D & O --> A --> W --> T --> G
    A --> M --> T
    G --> OR --> WA
    G --> AI
    OR --> AI
    G -- "SSH relay<br/>server-held key" --> H
    G --> P
```

Every request passes three independent checks: **Cloudflare Access** signs you in, the
**Worker** confirms the Access audience and owner email, and the **gateway** verifies the
signed assertion again and applies per-subject permissions. The tunnel is outbound-only,
so the server opens no inbound ports.

## What's inside

| | Component | What it does |
|---|---|---|
| 🛡️ | [**`gateway/`**](gateway) | Go service on `127.0.0.1:8787`. OIDC-verified routes for AI chat, model control, search, encrypted conversation sync, the SSH relay and the Minecraft panel proxy. Ships systemd unit templates. |
| ☁️ | [**`cloudflare/`**](cloudflare) | The `nexus-gateway` Worker. Checks Access, then forwards an allowlist of routes and methods over Workers VPC. Serves the panel only on its own hostname. |
| 🧠 | [**`agent-orchestrator/`**](agent-orchestrator) | Python service that turns chats into durable agent runs, with human review for every patch and command. |
| ✉️ | [**`mail/`**](mail) | Python mail service on `127.0.0.1:8898` behind [mail.liamjc.dev](https://mail.liamjc.dev). Stores your mailbox on Debian and sends through an SMTP relay. Standard library only. |
| 📂 | [**`workspace-agent/`**](workspace-agent) | Go read-only workspace bridge, one per host (Debian and NixOS). |
| 🤖 | [**`integrations/hermes/`**](integrations/hermes) | Optional Hermes engine worker used by the orchestrator. |
| 🔑 | [**`auth/keycloak/`**](auth/keycloak) | Self-hosted Nexus sign-in page: a Keycloak theme and realm that Cloudflare Access uses with instant auth, so you never see Cloudflare's login screen. |
| 🧰 | [**`scripts/`**](scripts) | Local gateway runner, Debian hardening, nftables rules and their tests, Access client registration. |

## Quick start

> [!TIP]
> The full walkthrough, including Cloudflare Access, Workers VPC and the tunnel, is the
> [Debian backend guide](https://nexus.liamjc.dev/docs/backend/debian/).

**1. Configure the gateway.** Copy the template to an owner-only file outside the repo and fill in your own values:

```sh
install -d -m 700 ~/.config/nexus-gateway
cp gateway/.env.example ~/.config/nexus-gateway/nexus.env
chmod 600 ~/.config/nexus-gateway/nexus.env
```

**2. Build and test it.**

```sh
cd gateway
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -trimpath -o nexus-gateway .
```

**3. Install the service.** Review the unit templates in [`gateway/`](gateway) for your host, then enable them with `systemctl --user` (or as system units).

**4. Deploy the Worker.**

```sh
cd cloudflare
cp wrangler.example.jsonc wrangler.jsonc   # git-ignored: Access AUD, owner email, VPC service
node --test
npx wrangler deploy
```

## Minecraft panel on its own hostname

The panel gets an origin that serves nothing else, so script running in it can never reach
the AI, workspace or SSH routes.

| Where | Setting |
|---|---|
| Worker | Custom domain such as `minecraft.example.com`, and `PANEL_HOSTNAME` set to it |
| Access | The Worker's Access application covers that hostname |
| Gateway | `NEXUS_MINECRAFT_PANEL_ORIGIN` (the panel's own origin) and `NEXUS_MINECRAFT_PUBLIC_ORIGIN=https://minecraft.example.com`, plus the `minecraft.panel` permission |

The Worker strips Cloudflare's `CF_*` cookies before forwarding, so the panel never sees the Access token.

## Tests

```sh
(cd gateway && CGO_ENABLED=0 go test ./...)
(cd workspace-agent && CGO_ENABLED=0 go test ./...)
(cd cloudflare && node --test)
(cd agent-orchestrator && python3 -m unittest)          # Linux only (uses fcntl)
python3 -m unittest discover -s scripts -p 'test_*.py'
(cd mail && python3 -m unittest test_server)
```

## Secrets stay on the server

> [!CAUTION]
> This repository holds code and `.example` templates only. Environment files, the tunnel
> token, SSH keys, Access audience tags and the live `wrangler.jsonc` stay on the server and
> are git-ignored. Never commit them, and report vulnerabilities privately as described in
> [SECURITY.md](SECURITY.md).

## The Nexus ecosystem

| Repository | What it is |
|---|---|
| [**Nexus**](https://github.com/ljcatherine/Nexus) | Overview, architecture and setup guides |
| [**NexusiOS**](https://github.com/ljcatherine/NexusiOS) | iPhone and iPad app |
| [**NexusNix**](https://github.com/ljcatherine/NexusNix) · [**NexusWindows**](https://github.com/ljcatherine/NexusWindows) | Nexus Desktop for Linux and Windows |
| [**NexusOnline**](https://github.com/ljcatherine/NexusOnline) | Web client at [nexus.liamjc.dev](https://nexus.liamjc.dev) |
| [**NexusAI**](https://github.com/ljcatherine/NexusAI) | Local models on a PS5 |
| [**NexusMinecraft**](https://github.com/ljcatherine/NexusMinecraft) | Minecraft server control panel, published through this gateway |
| **NexusBackend** (this repo) | Gateway, Worker, orchestrator and workspace agent |

<div align="center">
<sub>Nexus · by <a href="https://liamjc.dev">Liam Catherine</a> · <a href="https://nexus.liamjc.dev">nexus.liamjc.dev</a></sub>
</div>
