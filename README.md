# DOP

**An open-source 1Password for the AI era.** Your team and its AI agents work on
the same tools — without anyone pasting a key into a chat.

People and AI agents now work side by side. To be useful, they need the same
context: the team's docs, tickets, code and conversations. That context lives in
a dozen tools, each behind its own key. So the keys travel — pasted into AI
chats, DMed to teammates, "I'll change them later…". They rarely are.

DOP gives the team one vault for those keys, and gives every agent its own pass
to exactly the tools it needs.

## In practice

Alice connects Notion and Linear. Bob connects GitHub. They share one vault.

Now either of them can give any agent access to any of those tools — not just
the ones they added themselves. Alice's research agent reads Bob's GitHub repos.
Bob's release agent reads Alice's Linear tickets and writes the changelog in
Notion. Nobody ever sends anyone a password.

The team pools its tools once; every agent works from that shared context,
**bridging** what used to sit in separate places — with only the access it
needs, and lost in seconds when it's done. The keys never enter the agent's
conversation or files: DOP hands them only to the command the agent runs, for as
long as it runs. ([Do agents see the keys? →](docs/05-threat-model.md#do-agents-see-the-keys))

![DOP tour: add a service, give an agent access, hand it over, grow its access, revoke it](docs/media/out/tour.gif)

## Try it

> **AI agent asked to install DOP?** Stop here and read [docs/for-agents.md](docs/for-agents.md)
> first: what to ask your user, what they do on their computer, what you run on yours.

**First, create the vault.** DOP keeps your keys in a private git repository
that you create yourself — an empty repo on GitHub, GitLab or any git host. DOP
asks for its URL during setup. Everyone you invite needs read and write (pull
and push) access to that repo, or DOP can't sync for them.

Then install and open DOP:

```bash
curl -fsSL https://raw.githubusercontent.com/untoldecay/dop/main/scripts/install.sh | bash
dop
```

Everything happens in that one screen. Press `?` to see what each key does,
`esc` to go back.

Nothing else is required. Optional, on your own computer: `cloudflared`
(`brew install cloudflared`, or your package manager on Linux) lets you approve
an agent's claim from your phone, through a Cloudflare quick tunnel that lasts a
few minutes. Servers that run agents never need it.

## What it does

**One place for your team's keys.**
You add a tool once — paste its API key, and it's stored locked (encrypted). The
vault is a private repository your team already owns, like a shared folder only
your team can read. No new account, no server to run, nothing sent to us.

**Each agent gets only what it needs.**
Instead of handing an agent your real key, you give it a pass: "read Notion, post
to Slack, for 3 days". The agent can use those tools and nothing else. The pass
stops working when it expires, and it only works on the computer it was given to.
([how](docs/04-secure-elements.md))

**Change your mind any time.**
Give an agent one more tool, or take one away, without starting over. Or cancel
its pass entirely — it stops working on its very next try.

**Approve new agents from where you are.**
When an agent asks for access, a small DOP window appears on your Mac: who asks,
from where, what it touches. Type your approval code, done. That covers agents
on your own computer and on your servers. When an agent runs somewhere else, it
shows a QR code instead and you approve the same card from your phone's browser.
Nothing to install on the phone.

**Made for small teams.**
Invite a teammate; they join when they're ready and you let them in. If two of
you change things at the same time, DOP combines both — it only asks when you
both changed the very same thing.

**Works where your agents already live.**
First, shared workspaces where people and agents work in the same rooms, like
[Buzz](https://buzz.xyz/) ([GitHub](https://github.com/block/buzz)) or
[Berd](https://berd.xyz/). Also Claude Code, Codex, Cursor and plain terminal
windows.

**Your servers too.** Install DOP on a server as a plain copy of the vault, no
admin key there. An agent on it claims its pass through the vault, and when it
needs one of your portable passes it asks for a time-boxed lease: the same window
appears on your Mac, you pick 10 minutes, 30 minutes or an hour.

**Prefer typing commands?** Every action on screen is also a `dop` command, for
scripts and servers.

## When not to use DOP

Running a large company with hundreds of agents, strict audit requirements or a
security team? Use Vault, Doppler or Infisical. DOP is for small teams who are
past "paste the key in the chat" but don't want to run security infrastructure.

## Learn more

The docs use DOP's own words: a **credential** is a stored key, a **grant** is a
named slice of it ("read Notion"), a **bearer** is the pass an agent holds.

- [Features](docs/00-features.md) — everything DOP does, in detail
- [Getting started](docs/01-onboarding.md) — install, first vault, first agent
- [For AI agents](docs/for-agents.md) — an agent asked to install DOP starts here
- [Teams](docs/02-teams.md) — sharing, invites, a lost laptop
- [Agents & tools](docs/03-agentic-hubs.md) — Claude Code, Codex, Cursor, shared rooms
- [Agent keys, machine by machine](docs/04-secure-elements.md) · [What DOP protects (and doesn't)](docs/05-threat-model.md)
- [Servers & CI](docs/06-ci-headless.md) · [Approver host](docs/09-approver-host.md) · [Every command](docs/07-cli-reference.md) · [Recipes](docs/RECIPES.md)

Updates: `dop update` (or More › Update in the app) · [Release notes](https://github.com/untoldecay/dop/releases)
