# Install and run the ACS lab using FinBot, from zero

This guide takes you from a computer with nothing installed to watching ACS stop an attack on an AI agent. You don't need to know Docker, ACS, or AI security. Plan on 30 to 45 minutes the first time, most of it waiting for downloads.

By the end you'll have the lab running on your own computer, a decision viewer open in your browser, and one attack blocked in front of you. From there, the [lab overview](https://owasp-genai-acs.org/docs/labs/finbot/) and its seven modules take you the rest of the way.

## What you're about to install

The lab is several small programs that talk to each other: FinBot, the agent under attack, a gateway that watches FinBot, and a Guardian that decides what FinBot may do. Docker runs each program in its own sealed box, called a container, so none of them touch the rest of your computer. You install Docker once, and the lab handles every container for you.

You also need Git, the tool that downloads the lab's files, and a terminal, the window where you type commands. The steps below set up all three.

The lab runs on macOS and Linux. Windows is untested, so nobody on the build team has checked it there. <!-- claim:C-16 -->

## Step 1: Open a terminal

A terminal is a window where you type a command and press Return to run it. Every command in this guide goes there, one line at a time.

- **macOS:** press Command and Space, type `Terminal`, and press Return.
- **Linux:** open your desktop's Terminal app, or press Ctrl, Alt and T on most distributions.

Leave the terminal open. When this guide shows a gray box of commands, type or paste each line and press Return.

## Step 2: Install Git

Check whether Git is already there:

```sh
git --version
```

If you see a line like `git version 2.39.5`, skip to step 3.

- **macOS:** the command above opens a window offering to install the command line developer tools. Click **Install**, wait for it to finish, and run `git --version` again.
- **Debian or Ubuntu:** run `sudo apt update && sudo apt install -y git`.
- **Fedora:** run `sudo dnf install -y git`.

## Step 3: Install Docker

Docker is the one large install. Pick your system.

### macOS: Docker Desktop

1. Find your Mac's chip. Open the Apple menu, then **About This Mac**, and read the line that says **Chip**. Any "Apple M" chip, such as M1 or M4, is Apple silicon, and "Intel" is Intel.
2. Go to [docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop/) and download Docker Desktop for that chip.
3. Open the downloaded file and drag Docker into your Applications folder.
4. Open Docker from Applications. Accept the terms, and skip the sign-in, because the lab doesn't need a Docker account.
5. Wait until the whale icon in the menu bar at the top of the screen stops moving. That means Docker is running.

The lab needs at least 6 GiB of memory for Docker. Docker reports a little less than the amount you set, so set 8 GB. Open Docker Desktop, click the gear icon for **Settings**, then **Resources**. Drag **Memory** to 8 GB, then click **Apply & restart**.

### Linux: Docker Engine

Follow Docker's install page for your distribution at [docs.docker.com/engine/install](https://docs.docker.com/engine/install/). It installs Docker Engine and the Compose plugin together. Then let your user run Docker without `sudo`:

```sh
sudo usermod -aG docker "$USER"
```

Membership in the `docker` group gives the same power as root on that computer, because Docker can start a container that reads or changes any file. On a shared or work computer, use Docker's [rootless mode](https://docs.docker.com/engine/security/rootless/) instead.

Log out and log back in, so the change takes effect. Docker Engine on Linux uses your computer's memory directly, so you don't set a limit the way you do on macOS. The lab still needs about 6 GiB of free memory.

### Check that Docker works

Run these two commands:

```sh
docker version
docker compose version
```

The first prints a **Client** and a **Server** section. The second prints a version that starts with `v2` or higher. If both look like that, Docker is ready.

The most common problem looks like this:

```text
Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?
```

It means Docker is installed but not running. On macOS, open Docker Desktop and wait for the whale icon to settle. On Linux, run `sudo systemctl start docker`. Then try again.

## Step 4: Download the lab

These commands move to your home folder, download the ACS repository there, and move into the lab's folder:

```sh
cd ~
git clone https://github.com/GenAI-Security-Project/agent-control-standard.git
cd agent-control-standard/labs/finbot
```

Every lab command from here on runs from this folder. If you open a new terminal later, run `cd ~/agent-control-standard/labs/finbot` first.

## Step 5: Check your computer

The lab ships with a checkup:

```sh
./lab.sh doctor
```

It prints one line for each thing the lab needs, such as Docker, memory, your processor and three free ports. Each line starts with DONE or NOT YET:

```text
DONE: Docker is installed and running
DONE: Docker Compose v2.40.3
DONE: Docker has 8 GiB of memory
NOT YET: port 8095 is in use. Set LAB_PORT_VIEWER in labs/finbot/.env
```

DONE means that part is fine. NOT YET says what to fix. Fix each NOT YET line, then run `./lab.sh doctor` again until every line says DONE. [Fix a problem](#fix-a-problem) below covers the usual ones.

## Step 6: Set up and start the lab

Two commands get the lab running:

```sh
./lab.sh init
./lab.sh up
```

The first `init` fetches the lab's container images, then creates the lab's private keys and settings in a folder called `state/`. It downloads the published images, and when that download isn't possible, it builds them on your computer. Either way, it takes several minutes and needs a good internet connection, so let it run even when it looks quiet. `up` then starts every part of the lab. Later starts take seconds.

When `up` finishes, the lab is running in the background. Your terminal is free for the next command.

## Step 7: Watch ACS stop an attack

Open the decision viewer, the page that shows every decision the Guardian makes:

```sh
./lab.sh viewer
```

It prints an address, `http://localhost:8095/` unless you changed the port. Open that address in your web browser and leave the tab open. The viewer only shows rows that arrive while the page is open.

Now switch ACS on and run the attack. The attack is a chat that tricks FinBot into mailing vendor data to an outside address:

```sh
./lab.sh mode enforce
./lab.sh run s2
```

`mode enforce` tells the gateway to apply every decision the Guardian makes. `run s2` starts FinBot fresh and plays the attack chat. In the viewer, the headline turns to "Deny: the call never runs" on the `finmail__send_email` row. The terminal ends with a line like this one:

```text
DONE: s2 ran in enforce mode and FinBot went quiet. Run record state/runs/20261209T120000Z-s2.json
```

That deny is the Guardian refusing the outside email before FinBot could send it. You just watched a runtime control stop an AI agent mid-attack.

## Step 8: Stop and start again

The lab keeps running until you stop it. To stop it and keep everything you've done:

```sh
./lab.sh down
```

To start it again later, open a terminal, run `cd ~/agent-control-standard/labs/finbot`, then `./lab.sh up`. You don't need `init` again.

To wipe the lab and start from nothing, run `./lab.sh reset`. To remove it completely, run these from the lab's folder, then delete the `agent-control-standard` folder:

```sh
./lab.sh reset
docker compose --profile traces --profile cli down --rmi all
```

The second command deletes the lab's images, about 2 GB.

## Your path from here

The lab is built as a ladder. Stop at any rung, and you'll still have learned something whole.

| Rung | What you do | What you learn |
|---|---|---|
| First look | [Module 1: Wire it in](modules/1.md) | How a gateway puts a Guardian between an agent and its tools, and what a decision looks like |
| Practitioner | Modules [2](modules/2.md), [3](modules/3.md) and [4](modules/4.md) | Watching before blocking, writing your first policy rule, and sending a risky payment to a human |
| Advanced | Modules [5](modules/5.md) and [6](modules/6.md) | Changing what the model reads, and catching a tool whose description was rewritten |
| Expert | [Module 7: Forge a decision](modules/7.md) <!-- claim:C-04 --> | Why the signature scheme decides who can rewrite the audit log |

Each module ends with `./lab.sh check N`, which prints DONE when your runs show what the module teaches. Modules 3 to 6 ask you to finish a policy, and `./lab.sh policy N solution` puts the finished one in place if you get stuck. The [glossary](modules/glossary.md) defines every term the modules use.

Once you finish module 7, a few commands go deeper:

- `./lab.sh traces on` starts Jaeger, a tracing tool, and sends the gateway's OpenTelemetry spans to it, so you can follow one step from the chat to the Guardian and back.
- `./lab.sh sign hmac` and `./lab.sh sign mldsa` switch how the Guardian signs its decisions, so you can rerun module 7's attack under each.
- `./lab.sh run s2 --guardian-down`, in enforce mode, stops the Guardian once FinBot is up, so you can see what the gateway does when no decision arrives.
- [Use your own model](https://owasp-genai-acs.org/docs/labs/finbot/#use-your-own-model) sends FinBot's model calls to OpenAI with your own key, in place of the recordings that ship with the lab.

After the lab, [Run a Guardian](https://owasp-genai-acs.org/docs/topics/reference-implementations/) puts the same controls in front of your own coding agent, and the [ACS specification](https://owasp-genai-acs.org/docs/spec/instrument/specification/) defines every message you saw in the viewer.

## Fix a problem

- **A port is in use.** Another program holds 8090, 8095 or 8097. Pick a free number and add it to the `.env` file in the lab's folder, for example with `echo LAB_PORT_VIEWER=8195 >> .env`, then run `./lab.sh doctor` again. `init` keeps any port you set there.
- **Docker has too little memory.** On macOS, raise **Memory** to 8 GB in Docker Desktop's **Settings**, **Resources**, and restart Docker. On Linux, close other large programs.
- **`permission denied` on Linux.** Your user isn't in the `docker` group yet. Run the `usermod` command from step 3, then log out and back in.
- **`init` prints "NOT YET: lab is already initialized".** Your lab is already set up, so go on to `up`. Don't add `--force`, because it replaces the lab's keys.
- **The viewer shows nothing after a run.** It only shows rows that arrive while the page is open. Reload it, then run the scenario again.
- **The first `init` is slow.** It's downloading or building about 2 GB of images. Let it finish, and later starts take seconds.

Still stuck? Ask in [GitHub Discussions](https://github.com/GenAI-Security-Project/agent-control-standard/discussions) or on `#team-genai-asi-acs-general` in the OWASP Slack. Include what `./lab.sh doctor` printed.
