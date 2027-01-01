# Going live

Everything is built. These are the steps only the owner can do. Allow an afternoon.

## 1. Before you start

You need:

- **A web address.** Check the name Sentowl is free first: search the UK trade mark register (gov.uk/search-for-trademark) and Companies House.
- **A small Linux server** with at least 2 GB of memory, such as Ubuntu from Hetzner, DigitalOcean or AWS Lightsail.
- **An email sending account,** such as Postmark, Resend or Amazon SES. Follow its guide to add SPF, DKIM and DMARC to your domain, or alerts will land in junk.

## 2. Put it on the server

1. Point your web address at the server: add a DNS **A** record with the server's IP address.
2. Log in to the server and install Docker: https://docs.docker.com/engine/install/ubuntu/
3. In the server's firewall, allow only ports 22, 80 and 443.
4. Copy the project there. The project is private, so make a read-only deploy key on GitHub (the project's Settings, then Deploy keys), then run `git clone git@github.com:Jseb0/sentowl.git`.
5. Run `cd sentowl && sh deploy/start.sh`. It asks a few questions, starts everything and prints the address. It also gives you an invite code.

Open the address, sign up with the invite code and turn on the second login step.

**Save a copy of `deploy/.env` in your password manager.** Without its SECRET_KEY, saved GitHub keys and phone codes can't be read.

## 3. Test it

- [ ] The confirmation email arrives, and not in junk.
- [ ] Add your own site, prove it's yours and press **Keep watch**.
- [ ] Connect your Mac.
- [ ] Connect GitHub with a read-only key.
- [ ] Add a harmless DNS change or a new admin account, and check the email arrives.
- [ ] Leave it running for a week and count the false alarms.

## 4. Before strangers use it

- [ ] A professional tries to break in. This matters, because Sentowl holds customers' keys.
- [ ] Someone qualified checks the terms and privacy pages, then you set `LEGAL_REVIEWED='yes'`.
- [ ] You've registered with the Information Commissioner's Office, if their online check says you need to.
- [ ] You have business insurance that covers professional mistakes and cyber.
- [ ] Something outside the server watches `/healthz` and tells you if Sentowl itself goes down, such as UptimeRobot.
- [ ] Backups are copied somewhere else. Sentowl keeps 7 days on the server, in the `sentowl_data` volume under `backups`.

Then set `SIGNUPS='open'` in `deploy/.env` and run `sh deploy/start.sh` again.

## 5. To turn on the AI (optional)

1. Make an API key at https://platform.claude.com and set a monthly spending limit there.
2. Put it in `deploy/.env` as `ANTHROPIC_API_KEY='...'` and run `sh deploy/start.sh` again.
3. Each customer chooses whether to use it, on the Live guard page.

`AI_DAILY_LIMIT` caps how many times a day it's asked, across everyone. It's 300 unless you change it.

## 6. Try the live guard safely

1. On the Live guard page, press **Run a drill**.
2. Connect a spare Linux server with **Guard a server**. Leave it on **Only watch** for a week.
3. Add your own address to **Never block**, then choose **Stop attacks**.

## 7. To charge money

1. In Stripe, make a product with a monthly price.
2. Add a webhook to `https://YOUR-ADDRESS/stripe` for `checkout.session.completed`, `customer.subscription.updated` and `customer.subscription.deleted`.
3. Turn on Stripe's customer portal.
4. Fill in the three `STRIPE` settings and `PRICE_TEXT` in `deploy/.env`, and run `sh deploy/start.sh` again.
5. Test it with Stripe's test keys before using real ones.

## Looking after it

- **Update:** `git pull && sh deploy/start.sh`. Do this at least monthly so the parts underneath get security fixes.
- **See who's signed up:** `docker compose --env-file .env exec app python -m hosted.admin list`, from the `deploy` folder.
- **Give someone free access:** the same, with `free THEIR-EMAIL`.
- **See what went wrong:** `docker compose --env-file .env logs --tail 100 app`.

One small server should be fine for the first few hundred customers. After that it needs splitting up.
