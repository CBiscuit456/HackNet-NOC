# HackNet NOC v3.0.0
**A lightweight, headless monitoring dashboard built for homelabs.**

![HackNet NOC Dashboard](image.png)

I've spent the last few months building HackNet NOC. It started out as a custom monitor just for my own homelab, and after a lot of adapting and rewriting, it evolved into a fully-fledged, lightweight open-source dashboard.

The goal was simple: I wanted a unified view of my Proxmox nodes, VMware ESXi/vCenter hosts, NAS storage (TrueNAS/Synology/QNAP), Docker containers, Pterodactyl game servers, Pi-hole DNS, and media services. But I *didn't* want to spin up a massive, heavy stack with PostgreSQL or Redis just to do it.

HackNet runs on a fast Python/FastAPI backend with a local SQLite database. It's super light on resources, incredibly easy to deploy on a Raspberry Pi or Docker host, and actually enjoyable to use.

---

## ✨ Why I built this (and what makes it different)

* **Root Cause Analysis (No Alert Spam):** If a physical Proxmox host crashes, HackNet automatically links the dependent VMs and Docker containers to it. You get *one* critical alert for the host, instead of a massive flood of notifications for every single offline child service.
* **Works Offline on Your LAN:** All frontend assets are bundled locally—so even if your ISP/WAN goes completely offline, your wall-mounted dashboard stays live and accessible on your local network.
* **Auto-Discovery + Full Manual Control:** I hate managing massive `.env` files. Plug your API tokens into the Web UI during setup to map out your nodes, VMs, storage pools, and containers—and freely add, edit, pause, or delete targets anytime from the Admin Console.
* **Custom Scheduled Reports & 24h Incident History:** Choose your own timezone, exact report times, and which sections to include. Each Telegram/Discord report can include a **24-hour incident history** showing what went down, for how long, and the suspected fault—even if earlier alerts were cleared.
* **Anti-Flapping:** Built-in micro-retries for network checks ensure you don't get spammed on Discord or Telegram just because your network had a 2-second ping spike.
* **Custom Pinned HUD & Primary Host:** Pin the two infrastructure categories you care about most to the top of your dashboard and pick which host anchors your Compute Core panel.
* **Mobile-Friendly Action Center:** The desktop view gives you a dense data-grid for deep configuration, while mobile opens into a streamlined Action Center so you can quickly pause sensors or mute global sirens on the go.

---

## 🏗️ Where to host this

**Best Practice:** It is highly recommended to run this on a separate, dedicated device (like a Raspberry Pi, an old mini-PC, or a cheap VPS).

*Do not host HackNet on the exact server it is supposed to be monitoring.* If your main hypervisor loses power or crashes, HackNet will go down with it, and it won't be able to send you the offline alert!

---

## 🚀 Installation

### Option A: Docker (Highly Recommended)

Deploying via Docker is the cleanest method. You don't even need to download the source code; Docker will pull the pre-built image directly from GitHub.

1. Create a `docker-compose.yml` file anywhere on your system:
   ```yaml
   services:
     noc-api:
       image: ghcr.io/cbiscuit456/hacknet-noc:latest
       container_name: hacknet-noc-api
       restart: unless-stopped
       ports:
         - "8000:8000"
       volumes:
         - ./data:/app/data
       environment:
         - DB_NAME=/app/data/metrics.db
         - TZ=Etc/UTC # Optional: e.g. Africa/Johannesburg, America/New_York
       healthcheck:
         test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/setup/status', timeout=3)"]
         interval: 15s
         timeout: 5s
         retries: 5
         start_period: 10s

     noc-collector:
       image: ghcr.io/cbiscuit456/hacknet-noc:latest
       container_name: hacknet-noc-collector
       restart: unless-stopped
       volumes:
         - ./data:/app/data
       environment:
         - DB_NAME=/app/data/metrics.db
         - TZ=Etc/UTC
       command: python collector.py
       depends_on:
         noc-api:
           condition: service_healthy
   ```
2. Start the application:
   ```bash
   docker compose up -d
   ```
3. Navigate to `http://<your-ip>:8000` in your browser to begin the Setup Wizard.

### Option B: Bare Metal / Raspberry Pi OS (One-Liner)

If you prefer to run this directly on a Debian/Ubuntu-based system (or Raspberry Pi OS) without Docker, you can use the automated bash installer.

Just paste this into your terminal:
```bash
curl -sSL https://raw.githubusercontent.com/CBiscuit456/hacknet-noc/master/install.sh | sudo bash
```
*This script installs the required dependencies, clones the app to `/opt/hacknet-noc`, sets up the Python environment, and starts the background systemd services automatically.*

---

## ⚙️ Initial Setup

When you visit the dashboard for the first time, the **Web Setup Wizard** will guide you through the process. You'll be asked to provide:
* A Master Password (protects your Admin Console; API keys and tokens are encrypted at rest using a protected `data/.secret.key` file).
* Your Core WAN Routing IP (so the app knows if your actual ISP is down vs. a local network issue).
* Your Integration URLs and API Tokens.
* Your Telegram Bot / Discord Webhook URL for alerting.

---

## 🔄 Updating HackNet NOC

Updates are completely non-destructive. Your database (`data/metrics.db`), encryption key (`data/.secret.key`), API keys, and historical logs stay safe in your `data` directory.

**To update via Docker:**
```bash
docker compose pull
docker compose up -d
```

**To update via Bare Metal:**
Simply re-run the installation one-liner. It will detect the existing app at `/opt/hacknet-noc`, pull the latest code, update dependencies, and restart the services automatically.
```bash
curl -sSL https://raw.githubusercontent.com/CBiscuit456/hacknet-noc/master/install.sh | sudo bash
```

---

## 🛠️ Operations & Troubleshooting

* **Admin Panel:** Go to `http://<your-ip>:8000/admin` to trigger manual network polls, customize report schedules/timezone/sections, choose your primary compute host, update API keys, map custom Ping/TCP/HTTP sensors, or mute global sirens.
* **Accurate Proxmox RAM:** By default, Proxmox only reports the *allocated* RAM of a VM. To see the *true* RAM usage on your dashboard, enable the "QEMU Guest Agent" in your Proxmox VM hardware options, and install the agent inside the guest OS (`sudo apt install qemu-guest-agent`).
* **Synology Volume Usage:** Online status and CPU/RAM work with a standard read-only DSM user; volume disk capacity requires an administrator DSM account.
* **Database Maintenance:** The system handles its own database cleanup. It automatically prunes metrics older than 7 days and event logs older than 30 days to keep the database small and SD-card friendly.

---

## 🗑️ Uninstalling

If you ever need to remove HackNet NOC, here is how to do it cleanly without leaving junk files behind.

**If deployed via Docker:**
```bash
# Spin down containers and remove orphaned volumes
docker compose down -v --remove-orphans

# Delete the associated Docker images
docker rmi ghcr.io/cbiscuit456/hacknet-noc:latest

# Remove persistent data
sudo rm -rf data/ docker-compose.yml
```

**If deployed via Bare Metal:**
```bash
# Stop and disable the background services
sudo systemctl stop hacknet-api hacknet-collector
sudo systemctl disable hacknet-api hacknet-collector

# Delete the systemd service files and reload the daemon
sudo rm /etc/systemd/system/hacknet-api.service
sudo rm /etc/systemd/system/hacknet-collector.service
sudo systemctl daemon-reload

# Wipe the application directory
sudo rm -rf /opt/hacknet-noc/
```










