# osint-toolkit

An intelligence-focused index of **OSINT**, **Cyber Threat Intelligence (CTI)**, and **public data investigation** tools.

This repository is designed for:
- OSINT practitioners
- Threat intelligence analysts
- Security researchers
- Investigators & journalists

The focus is **methodology-first**, not tool spam.

---

## Scope & Philosophy

- Open-source and publicly accessible resources only
- No leaked databases or illegal content
- Tools are categorized by **investigation objective**, not popularity
- Emphasis on **signal over noise**

---

## Table of Contents

- General Search & Discovery  
- Google Dorks & Advanced Search  
- Threat Intelligence & CTI  
- Domains, IPs & Infrastructure  
- Data Breaches & Credential Exposure  
- Social Media Intelligence (SOCMINT)
- Synthetic Media & AI content Detetction 
- Image & Video Intelligence (IMINT / VIDINT)  
- Geospatial Intelligence (GEOINT)  
- Dark Web & Underground Sources  
- Automation & Frameworks  
- Research, Academia & Reports  

 ## General Search & Discovery
Core search engines and discovery platforms used during OSINT and CTI investigations.
- **[Google Search](https://www.google.com)** — Advanced operators and indexing for open-source research.
- **[Bing](https://www.bing.com)** — Alternative indexing that often surfaces assets missed by Google.
- **[DuckDuckGo](https://duckduckgo.com)** — Privacy-focused search engine useful for neutral and de-biased queries.
- **[Yandex](https://yandex.com)** — Strong coverage for Eastern European and Russian-language content.
- **[Perplexity](https://www.perplexity.ai)** — AI-assisted search with cited sources and traceable references.
- **[Mojeek](https://www.mojeek.com)** — Independent crawler-based search engine with minimal tracking.
- **[Swisscows](https://swisscows.com)** — Privacy-first search engine hosted in Switzerland.
- **[Gigablast](https://www.gigablast.com)** — Open-source inspired search engine with its own index.
- **[Marginalia Search](https://search.marginalia.nu)** — Focuses on non-commercial, independent web content.
- **[Internet Archive Search](https://archive.org)** — Search across archived web pages, documents, and media.
- **[Wolfram Alpha](https://www.wolframalpha.com)** — Structured, computational intelligence for factual queries.

- ## Google Dorks & Advanced Search

Advanced search operators and query techniques used to discover publicly exposed information indexed by search engines.

These methods are widely used in OSINT, threat intelligence, and security research to identify misconfigurations, exposed assets, and sensitive data leaks.

---

## Official Documentation & References

- **Google Advanced Search Operators**  
  https://support.google.com/websearch/answer/2466433

- **Google Search Help Center**  
  https://www.google.com/advanced_search

- **OWASP Google Dorking Guide**  
  https://owasp.org/www-community/attacks/Google_Hacking

- **Exploit Database – Google Hacking Database (GHDB)**  
  https://www.exploit-db.com/google-hacking-database

---

### Common Google Dork Operators
- **site:** Limit results to a specific domain  
  - Example: `site:example.com`

- **filetype:** Search for specific file formats  
  - Example: `filetype:pdf`, `filetype:xlsx`, `filetype:sql`

- **intitle:** Search for keywords in page titles  
  - Example: `intitle:"index of"`

- **inurl:** Search for keywords within URLs  
  - Example: `inurl:admin`

- **cache:** View cached versions of pages  
  - Example: `cache:example.com`

- **related:** Find websites related to a domain  
  - Example: `related:example.com`

---

### Sensitive Information Discovery

Used to identify unintentionally exposed files and documents.

- Configuration files  
  - `filetype:env`
  - `filetype:yaml`
  - `filetype:ini`

- Backup and archive files  
  - `filetype:zip`
  - `filetype:tar`
  - `filetype:bak`

- Credential-related documents  
  - `filetype:txt password`
  - `filetype:xlsx credentials`

---

### Directory Listing & Open Indexes

Identify misconfigured web servers exposing directory contents.

- `intitle:"index of"`
- `intitle:"index of" backup`
- `intitle:"index of" confidential`

Reference:
- https://www.exploit-db.com/google-hacking-database?category=Files

---

### Cloud & DevOps Exposure

Discover publicly indexed cloud resources and development artifacts.

- Cloud storage references  
  - `site:s3.amazonaws.com`
  - `site:blob.core.windows.net`
  - `site:storage.googleapis.com`

- CI/CD and development files  
  - `filetype:yml github`
  - `filetype:json api_key`
  - `filetype:log password`

References:
- https://cloud.google.com/security
- https://owasp.org/www-project-top-ten/

---

### Ethical Use Notice

Google dorking should only be performed for **educational, defensive, and lawful research purposes**.

Researchers should avoid interacting with exposed systems or downloading sensitive data.

## Threat Intelligence & CTI

Tools, platforms, and data sources used to identify, track, and analyze cyber threats, threat actors, infrastructure, and campaigns.

### Threat Intelligence Platforms
- **AlienVault OTX** — Community-driven threat intelligence and IOC sharing.  
  https://otx.alienvault.com/
- **VirusTotal** — Malware scanning and indicator enrichment using multiple engines.  
  https://www.virustotal.com/
- **Hybrid Analysis** — Automated malware behavior analysis sandbox.  
  https://www.hybrid-analysis.com/
- **MalwareBazaar** — Malware sample repository with hashes and metadata.  
  https://bazaar.abuse.ch/
- **ANY.RUN** — Interactive online malware sandbox environment.  
  https://any.run/
  ### Threat Feeds & IOC Sources
- **AbuseIPDB** — Reputation database of malicious IP addresses.  
  https://www.abuseipdb.com/
- **Spamhaus** — Intelligence on spam, botnets, and malicious infrastructure.  
  https://www.spamhaus.org/
- **Feodo Tracker** — Tracking command-and-control servers for botnets.  
  https://feodotracker.abuse.ch/
- **URLhaus** — Collection of malicious URLs used for malware distribution.  
  https://urlhaus.abuse.ch/
- **PhishTank** — Verified phishing URLs and phishing intelligence.  
  https://phishtank.org/
  ### Threat Actor & Campaign Research
- **MITRE ATT&CK** — Knowledge base of adversary tactics, techniques, and procedures (TTPs).  
  https://attack.mitre.org/
- **MISP** — Open-source platform for sharing threat intelligence and indicators.  
  https://www.misp-project.org/
- **OpenSanctions** — Sanctions lists, PEPs, and high-risk entities database.  
  https://www.opensanctions.org/
- **IntelX** — Search engine for leaked data, dark web content, and technical artifacts.  
  https://intelx.io/
### Infrastructure & Exposure Analysis
- **Shodan** — Search engine for internet-exposed devices and services.  
  https://www.shodan.io/
- **Censys** — Internet-wide asset discovery and infrastructure intelligence.  
  https://search.censys.io/
- **GreyNoise** — Differentiates background internet noise from real threats.  
  https://www.greynoise.io/
- **Pulsedive** — Threat intelligence enrichment and risk analysis platform.  
  https://pulsedive.com/

  ## Domains, IPs & Infrastructure

Tools and services used to analyze domains, IP addresses, hosting infrastructure, certificates, DNS records, and exposed services.

### Domain & DNS Intelligence
- **WHOIS** — Domain registration records and ownership metadata.  
  https://who.is/
- **ViewDNS** — DNS records, reverse IP lookup, and historical DNS data.  
  https://viewdns.info/
- **SecurityTrails** — Domain, DNS, and infrastructure history tracking.  
  https://securitytrails.com/
- **DomainTools** — Domain ownership, pivoting, and risk profiling.  
  https://www.domaintools.com/
- **DNSDumpster** — DNS recon and subdomain discovery tool.  
  https://dnsdumpster.com/
### IP & Network Intelligence
- **IPinfo** — IP geolocation, ASN, and network ownership data.  
  https://ipinfo.io/
- **ARIN / RIPE / APNIC** — Regional internet registry lookups.  
  https://www.arin.net/  
  https://www.ripe.net/  
  https://www.apnic.net/
- **BGPView** — ASN, prefix, and BGP routing information.  
  https://bgpview.io/
- **IPVoid** — IP reputation and blacklist checking.  
  https://www.ipvoid.com/

### Internet-Wide Scanning & Exposure
- **Shodan** — Discover exposed services, devices, and banners.  
  https://www.shodan.io/
- **Censys** — Internet asset discovery using certificates and scans.  
  https://search.censys.io/
- **ZoomEye** — Cyberspace search engine for exposed assets.  
  https://www.zoomeye.org/
- **FOFA** — Search engine for internet-connected devices and services.  
  https://fofa.info/
  ### Certificates & Web Infrastructure
- **crt.sh** — Certificate Transparency logs for subdomain discovery.  
  https://crt.sh/
- **CertSpotter** — SSL certificate monitoring and alerts.  
  https://certspotter.com/
- **BuiltWith** — Website technology stack profiling.  
  https://builtwith.com/
- **Wappalyzer** — Identify technologies used on websites.  
  https://www.wappalyzer.com/
  ### Cloud & Hosting Attribution
- **GrayHat Warfare** — Public cloud storage exposure search.  
  https://grayhatwarfare.com/
- **PublicWWW** — Source code and technology fingerprint search.  
  https://publicwww.com/
- **Hunter.io** — Domain-based email infrastructure discovery.  
  https://hunter.io/

  ## Data Breaches & Credential Exposure

Resources used to identify leaked credentials, breached accounts, exposed databases, and compromised personal or corporate data.

### Breach & Credential Lookup
- **Have I Been Pwned** — Check emails and usernames against known data breaches.  
  https://haveibeenpwned.com/
- **DeHashed** — Search leaked credentials, emails, usernames, IPs, and domains.  
  https://www.dehashed.com/
- **BreachDirectory** — Aggregated breach data search for emails and usernames.  
  https://breachdirectory.org/
- **LeakCheck** — Credential leak detection for emails, usernames, and domains.  
  https://leakcheck.io/
- **IntelX (Intelligence X)** — Search leaked datasets, documents, and credentials.  
  https://intelx.io/
  ### Password & Combo List Intelligence
- **Scylla.sh** — Search engine for leaked passwords and credential dumps.  
  https://scylla.sh/
- **Snusbase** — Breach database search for usernames, emails, and passwords.  
  https://snusbase.com/
- **WeLeakInfo (Archived)** — Historical breach intelligence reference.  
  https://weleakinfo.to/

### Paste & Leak Monitoring
- **Pastebin** — Public paste monitoring for leaked credentials and data.  
  https://pastebin.com/
- **Pastebin Archive** — Historical paste indexing and analysis.  
  https://psbdmp.cc/
- **Ghostbin** — Anonymous text sharing often used for leaks.  
  https://ghostbin.com/
  ### Dark Web & Marketplace Monitoring
- **DarkSearch** — Search engine for Tor (.onion) content.  
  https://darksearch.io/
- **Ahmia** — Tor search engine with indexed onion services.  
  https://ahmia.fi/
- **OnionSearch** — Command-line tool for searching Tor networks.  
  GitHub - megadose/OnionSearch: OnionSearch is a script that scrapes urls on different .onion search
  #### Enterprise & Defensive Monitoring
- **SpyCloud** — Enterprise breach monitoring & ATO prevention.  
  https://spycloud.com/
- **Constella Intelligence** — Digital identity risk & breach intelligence.  
  https://constella.ai/
- **RiskIQ (PassiveTotal)** — Infrastructure & breach correlation.  
  https://community.riskiq.com/

#### Ethical & Legal Use
All tools listed are intended for **defensive security, threat intelligence, fraud prevention, and OSINT research**.  
Misuse of leaked data or unauthorized access is illegal and unethical.

## Social Media Intelligence (SOCMINT)
FACEBOOK

🟢 Facebook Friend List Scraper
https://github.com/
Purpose: Scrape large Facebook friend lists without aggressive rate limiting.

🟢 Facebook Search
https://www.facebook.com/search/
Purpose: Native Facebook graph search for people, posts, pages, and groups.

🟢 Fanpage Karma
https://www.fanpagekarma.com/
Purpose: Analyze Facebook page engagement, growth, and performance.

🟢 FB Sleep Stats
https://github.com/
Purpose: Behavioral analysis using Facebook activity timestamps.

🟢 Find My Facebook ID
https://findmyfbid.com/
Purpose: Resolve numeric Facebook IDs for profiles, pages, and groups.

🟢 Have I Been Zuckered
https://haveibeenzuckered.com/
Purpose: Check if phone numbers appeared in historic Facebook breaches.
  
🟢 Lookup-ID
https://lookup-id.com/
Purpose: Extract Facebook profile, group, and page IDs.

🟢 Search Is Back
https://searchisback.com/
Purpose: Advanced keyword and people search on Facebook.

🆕 IntelX Facebook Datasets
https://intelx.io/
Purpose: Search leaked Facebook-related datasets and identifiers.

🆕 CrowdTangle (Meta)
https://www.crowdtangle.com/
Purpose: Track public Facebook content spread and engagement (journalism/research).

INSTAGRAM

  🟢 Dolphin Radar
https://dolphinradar.com/
Purpose: View public Instagram posts, stories, and profiles anonymously.

🟢 Iconosquare
https://www.iconosquare.com/
Purpose: Instagram analytics and engagement intelligence.

🟢 Instagram Monitor
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Track Instagram profile changes and activity in real time.

🟢 InstagramPrivSniffer
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Research access to private Instagram media (OSINT use).

🟢 Osintgram
GitHub - Datalux/Osintgram: Osintgram is a OSINT tool on Instagram. It offers an interactive shell t
Purpose: CLI OSINT tool for Instagram usernames, emails, and metadata.

🟢 Osintgraph
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Visualize Instagram relationships using Neo4j.

🟢 Toutatis
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Extract emails, phone numbers, and metadata from Instagram accounts.

🆕 Inflact Tools
https://inflact.com/
Purpose: Username, hashtag, and profile intelligence for Instagram.

🆕 Picuki
https://www.picuki.com/
Purpose: Anonymous Instagram browsing and content inspection.

TWITTER/X

🟢 Twitter Advanced Search
https://twitter.com/search-advanced
Purpose: Filter tweets by keywords, users, dates, and engagement.

🟢 Twint
GitHub - twintproject/twint: An advanced Twitter scraping & OSINT tool written in Python that doesn'
Purpose: Scrape tweets without API access.

🟢 TweetMap
https://www.omnisci.com/demos/tweetmap
Purpose: Visualize tweets by geolocation.

🟢 Trends24
https://trends24.in/
Purpose: Monitor trending topics by country and city.

🆕 Twemex
https://twemex.app/
Purpose: Search Twitter bios, followers, and conversations.

🆕 Followerwonk
https://followerwonk.com/
Purpose: Analyze Twitter/X followers and bios.

REDDIT

🟢 Arctic Shift
https://arctic-shift.photon-reddit.com/
Purpose: Access historical Reddit data via API and web UI.

🟢 Pushshift API
https://pushshift.io/
Purpose: Search deleted and archived Reddit posts/comments.

🟢 PullPush
https://pullpush.io/
Purpose: Investigate removed Reddit submissions and comments.

🟢 Reddit Comment Search
https://redditcommentsearch.com/
Purpose: Search comments by username.

🟢 Reddit Universal scammers list
https://www.universalscammerlist.com/
Purpose:This acts as the website-portion for the subreddit /r/universalscammerlist.

🆕 Reveddit
https://www.reveddit.com/
Purpose: Detect removed or censored Reddit content.

🆕 Unddit
https://unddit.com/
Purpose: View deleted Reddit comments in near real time.

PINTEREST

🟢 Pingroupie
https://pingroupie.com/
Purpose: Discover Pinterest group boards and contributors.

🟢 Pinterest Pin Stats
https://www.pinterest.com/
Purpose: Analyze hidden engagement metrics for Pinterest pins.

WHATSAPP

🟢 WhatsApp Click-to-Chat
https://wa.me/
Purpose: Verify if a phone number is registered on WhatsApp.

🟢 WhatsApp Group Links Search
https://www.whatsapgrouplinks.org/
Purpose: Discover public WhatsApp groups via indexed invite links.

🟢 WhatsApp Monitor (Metadata)
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Analyze profile photo changes, status timing, and online indicators.

🆕 CallMeBot WhatsApp
https://www.callmebot.com/
Purpose: Trigger WhatsApp interactions for number verification workflows.

VKontakte

🟢 VK People Search
https://vk.com/search
Purpose: Search VK users by name, city, education, and employer.

🟢 VK Watch
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Monitor VK profiles for changes in posts, photos, and friends.

🟢 VK Profile Analyzer
https://vk.com/app
Purpose: Extract public VK metadata including groups and interests.

🆕 SocialGrep VK
https://socialgrep.com/
Purpose: Keyword search across VK posts and comments.

DISCORD

🟢 Discord Server Discovery
https://disboard.org/
Purpose: Discover public Discord servers by topic, language, and keywords.

🟢 Discord.me
https://discord.me/
Purpose: Index of public Discord servers and communities.

🟢 DiscordServers
https://discordservers.com/
Purpose: Search and analyze public Discord communities.

🟢 Discord ID Lookup
https://discord.id/
Purpose: Resolve user, server, and channel IDs from Discord profiles.

🟢 Discord Lookup
https://discordlookup.com/
Purpose: Fetch public Discord user metadata and avatar history.

🟢 Discord History Tracker
https://github.com/
Purpose: Track message edits, deletions, and activity patterns (where permitted).

🟢 Discord Chat Exporter
GitHub - Tyrrrz/DiscordChatExporter: Saves Discord chat logs to a file
Purpose: Export Discord messages for offline analysis and evidence preservation.

🟢 Discord OSINT Toolkit
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Collection of scripts for Discord reconnaissance and metadata analysis.

🆕 SocialGrep (Discord)
https://socialgrep.com/
Purpose: Keyword search across public Discord message datasets.

🆕 IntelligenceX (Discord)
https://intelx.io/
Purpose: Search indexed Discord leaks, chats, and shared artifacts.

TELEGRAM

🟢 TgramSearch
https://tgramsearch.com/
Purpose: Search Telegram channels and groups by keyword.

🟢 Telegram Finder
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Identify Telegram users via phone, email, or LinkedIn.

🟢 Telemetr
https://telemetr.io/
Purpose: Telegram channel analytics and discovery.

🟢 Telegago
https://telegago.com/
Purpose: Google-style dorking for Telegram channels.

🟢 Telepathy
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Archive and analyze Telegram conversations.

🟢 Tosint
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: OSINT extraction from Telegram bots and channels.

🆕 TGStat
https://tgstat.com/
Purpose: Telegram channel statistics and influence tracking.

🆕 Lyzem
https://lyzem.com/
Purpose: Monitor Telegram narratives and disinformation.

TELEGRAM BOTS

Identity, Username & Account Analysis
- **@MaigretOSINTBot**  
  Username search across 1,000+ websites directly from Telegram.  
  Purpose: Identity correlation & footprint mapping.

- **@SangMataInfo_bot**  
  Shows historical Telegram username changes.  
  Purpose: Alias tracking & evasion detection.

- **@creationdatebot**  
  Estimates Telegram account creation date.  
  Purpose: Sockpuppet & burner account analysis.

- **@username_to_id_bot**  
  Converts usernames to Telegram user/channel IDs.  
  Purpose: Metadata resolution & automation workflows.

  Phone Number & Email Intelligence
- **@DetectivaBot**  
  Phone & email OSINT search across multiple datasets.  
  Purpose: Identity enrichment & cross-platform correlation.

- **@LeakOSINTBot**  
  Checks phone numbers and emails against leaked datasets.  
  Purpose: Breach exposure verification.

- **@PasswordSearchBot**  
  Searches leaked credentials linked to emails.  
  Purpose: Account takeover & credential reuse analysis.

- **@Sherlock_OSINT_Bot**  
  Username, phone, and email lookup.  
  Purpose: Rapid reconnaissance.

  Vehicle, Property & Regional Intelligence

  - **@AVinfoBot**  
  Vehicle history via plate, VIN, or phone number.  
  Purpose: Asset & fraud investigations.

- **@AutoNomerBot**  
  Finds vehicle images by license plate.  
  Purpose: Visual verification & geolocation hints.
  
  Geolocation & Network Metadata

  - **@GeoMacFinderBot**  
  Wi-Fi access point location via BSSID/MAC address.  
  Purpose: Geolocation pivoting.

- **@WhoisDomBot**  
  Domain & IP WHOIS lookups inside Telegram.  
  Purpose: Infrastructure reconnaissance.

- **@IPScoreBot**  
  IP reputation & risk scoring.  
  Purpose: Fraud & abuse analysis

  Dark Web & Threat Intelligence

  - **@IntelXBot**  
  Interface to Intelligence X datasets (leaks, dark web, documents).  
  Purpose: Threat intel & breach investigations.

- **@DarkWebInformerBot**  
  Tracks threat actors, leaks, and underground activity.  
  Purpose: Early-warning intelligence.

- **@OnionScanBot**  
  Onion service metadata lookup.  
  Purpose: Dark web infrastructure awareness.

  Channel, Group & Message Discovery

- **@TGStatBot**  
  Telegram channel analytics and discovery.  
  Purpose: Influence & reach analysis.

- **@TelemetrBot**  
  Channel statistics, trends, and growth metrics.  
  Purpose: Propaganda & campaign monitoring.

- **@SearchForChatsBot**  
  Search Telegram chats by keywords.  
  Purpose: Topic-based reconnaissance.

- **@SurftgBot**  
  Message-level search across Telegram.  
  Purpose: Content & narrative tracking.

 Advanced OSINT & Automation

- **@HimeraSearchBot**  
  Aggregated OSINT search (people, phones, vehicles, courts).  
  Purpose: Multi-source intelligence pivoting.

- **@OsintKitBot**  
  Ukrainian-focused OSINT (phones, emails, IDs, vehicles).  
  Purpose: Regional intelligence research.

- **@OpenSourceIntelBot**  
  General OSINT utilities and quick lookups.  
  Purpose: Rapid analyst workflows.
  

TUMBLR

🟢 Tumblr Search
https://www.tumblr.com/search
Purpose: Native Tumblr keyword and tag search.

🟢 Tumblr Tool
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Extract posts, likes, followers, and reblogs from Tumblr blogs.

🟢 TumblThree
GitHub - johanneszab/TumblThree: A Tumblr Blog Backup Application
Purpose: Archive Tumblr blogs locally for analysis.

🆕 Tumblr Tag Viewer
https://tumblr.com/tagged/
Purpose: Track communities and trends via Tumblr tags.

LINKEDLN

🟢 LinkedIn Search
https://www.linkedin.com/search/
Purpose: Search people, companies, jobs, and posts.

🟢 LinkedIn X-Ray (Google Dork)
site:linkedin.com/in
Purpose: Discover profiles bypassing LinkedIn search limits.

🟢 LinkedInt
GitHub - vysecurity/LinkedInt: LinkedIn Recon Tool
Purpose: OSINT tool to gather LinkedIn employee data.

🟢 Hunter LinkedIn Extension
https://hunter.io/
Purpose: Discover corporate email formats from LinkedIn profiles.

🆕 PhantomBuster
https://phantombuster.com/
Purpose: Automate LinkedIn data collection and enrichment.

STEAM

🟢 OSINT-Steam
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Extract public Steam profile data and friends lists.

🟢 SteamID Finder
https://steamid.io/
Purpose: Resolve SteamID, vanity URLs, and linked accounts.

🟢 SteamRep
https://steamrep.com/
Purpose: Reputation and abuse intelligence for Steam accounts.

🆕 SteamDB
https://steamdb.info/
Purpose: Analyze Steam account activity, ownership, and metadata

GITHUB

🟢 GitHub Search
Build software better, together
Purpose: Search users, repositories, commits, and code.

🟢 GitHub Monitor
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Track GitHub user activity and repository changes.

🟢 GitHubRecon
GitHub · Change is constant. GitHub keeps you ahead.
Purpose: Username and email reconnaissance on GitHub.

🟢 Shhgit
https://github.com/eth0izzle/shhgit
Purpose: Detect leaked secrets in GitHub repositories.

🆕 TruffleHog
GitHub - trufflesecurity/trufflehog: Find, verify, and analyze leaked credentials
Purpose: Scan GitHub for exposed credentials and secrets.

TikTok

- TikTok Timestamp — https://tiktoktimestamp.com
  Determine the exact publication time of a TikTok video.

- TikStats — https://tikstats.org
  Detailed growth statistics for TikTok accounts.

- TikTok Scraper — https://github.com/drawrowfly/tiktok-scraper
  Scrape videos, users, hashtags, and metadata.

- TikTok Downloader — https://ssstik.io
  Download TikTok videos.

- TikTokD — https://tiktokd.com
  TikTok video downloader.

- Snaptik — https://snaptik.app
  TikTok video downloader.

- TikTake — https://tiktake.net
  TikTok video downloader.

- Exolyt — https://exolyt.com
  TikTok profile analytics.

- TikBuddy — https://tikbuddy.com
  TikTok profile analytics.

- MaveKite — https://mavekite.com
  Engagement analytics for last 40 videos.

- TikRank — https://tikrank.com
  Country-based TikTok ranking and comparison.

- TikTok Creative Center — https://ads.tiktok.com/business/creativecenter
  Trending hashtags, songs, creators, and videos.

OnlyFans

- FansMetrics — https://fansmetrics.com
  Search across millions of OnlyFans accounts.

- OnlySearch — https://onlysearch.co
  OnlyFans user search engine.

- OnlyFinder — https://onlyfinder.com
  Search profiles by people, images, and deals.

- Hubite OnlyFans Search — https://hubite.com/onlyfans-search
  OnlyFans profiles search with price filters.

- SimilarFans — https://similarfans.com
  Find OnlyFans profiles using advanced filters.

- FanSearch — https://fansearch.com
  Search OnlyFans profiles by country, price, or category.

Twitch

- Twitch Tools — https://twitch-tools.rootonline.de
  Export full follower lists and channel data.

- Twitch Tracker — https://twitchtracker.com
  Detailed Twitch streamer analytics.

- SullyGnome — https://sullygnome.com
  Advanced Twitch statistics and trends.

- Twitch Stream Filter — https://www.twitch.tv/directory
  Filter streams by game, title, language, viewers.

- Untwitch — https://untwitch.com
  Twitch video downloader.

- Twitch Overlap — https://twitchoverlap.com
  Audience overlap between Twitch channels.

- Justlog — https://justlog.tv
  Export Twitch chat messages.

- Pogu Live — https://pogu.live
  Watch deleted or sub-only VODs.

- Twitch Recover — https://github.com/TwitchRecover/TwitchRecover
  Recover deleted Twitch VODs.

- Twitch Database — https://twitchdatabase.com
  Followers, channel metadata, and role lookup.

- Twitch Insights — https://twitchinsights.net
  Account stats, bots, extensions, teams.

- Twitch Followage Tool — https://twitch.followage.io
  View follow history with dates.

Spotify

- ZSpotify — https://github.com/Footsiefat/zspotify
  Spotify track downloader.

- Chosic — https://www.chosic.com
  Analyze playlists, moods, genres, decades.

- Spotify Downloader — https://spotifydown.com
  Download Spotify playlists via YouTube.

- ChartMasters Spotify Tool — https://chartmasters.org/spotify-streaming-numbers-tool/
  Spotify streaming statistics.

Roblox

- Rolimon’s — https://www.rolimons.com
  Roblox user stats, limited items, trade history, value tracking.

- RBLX.trade — https://rblx.trade
  Roblox limited item values and trading analysis.

- Bloxlink — https://blox.link
  Link Roblox accounts with Discord; useful for cross-platform pivoting.

- Roblox Username History — https://www.roblox.com/users/profile?username=
  Check past usernames by pivoting from profile data.

- Roblox API Explorer — https://create.roblox.com/docs/reference/engine
  Query user, game, asset, and group metadata via official APIs.

- Roblox Group Finder — https://www.roblox.com/groups
  Identify groups a user owns or participates in.

- RoSearcher — https://github.com/sixsixfive/RoSearcher
  Roblox username enumeration and profile lookup.

- Roblox Badge Finder — https://www.roblox.com/develop
  Analyze badges earned across games to infer behavior patterns.

- Roblox Game History — https://www.roblox.com/users/profile
  View public play history and created games.

- Roblox Catalog — https://www.roblox.com/catalog
  Pivot on avatar items, accessories, and ownership links.

Minecraft

- MineSight — https://minesight.gg
  OSINT by Minecraft nickname: servers, history, linked socials.

Xbox

- XboxGamertag — https://xboxgamertag.com
  Search Xbox Live users and gaming history.

Office365

- Oh365UserFinder — https://github.com/dievus/Oh365UserFinder
  Check if an email is tied to Office365.

- o365chk — https://github.com/0xZDH/o365chk
  Enumerate Office365 domains and instances.

OneDrive

- OneDrive Enumeration Tool — https://github.com/nyxgeek/onedrive_user_enum
  Enumerate OneDrive users within a company domain.

Udemy

- Udemy Video Playback Speed — https://chrome.google.com/webstore/detail/udemy-video-playback-speed
  Control video playback speed on Udemy.


BLOGSEARCH

🟢 BlogSearchEngine
https://www.blogsearchengine.org/
Purpose: Search blog posts by keyword and topic.

🟢 Notey
https://notey.com/
Purpose: Discover niche blogs and authors.

🟢 Twingly
https://www.twingly.com/
Purpose: Track blog mentions and influence.

🆕 Substack Search
https://substack.com/search
Purpose: Identify writers, newsletters, and narratives.

FORUMS

🟢 4chan Search
https://4chansearch.com/
Purpose: Search threads and archives across 4chan boards.

🟢 BoardReader
https://boardreader.com/
Purpose: Meta-search engine for forums and message boards.

🟢 BuiltWith Forum Lookup
https://builtwith.com/
Purpose: Identify forum platforms used by websites.

🟢 Facebook Groups
https://www.facebook.com/groups/
Purpose: Investigate public group discussions and members.

🟢 Google Groups
https://groups.google.com/
Purpose: Search historical mailing lists and discussions.

🟢 LinkedIn Groups
https://www.linkedin.com/groups/
Purpose: Professional discussion and network intelligence.

🟢 Yahoo Groups Archive
https://archive.org/
Purpose: Access archived Yahoo Groups discussions.

🆕 Discourse Search
https://www.discourse.org/
Purpose: Investigate modern forums running on Discourse.

## Synthetic Media & AI content Detetction

### AI Image Detection

AI or Not
https://www.aiornot.com
 Detect AI-generated images

Hive Moderation (Image)
https://hivemoderation.com/ai-generated-content-detection
 Enterprise AI image detection

Illuminarty
https://illuminarty.ai
 Detect AI-generated images and artwork

WasItAI
https://wasitai.com
 Simple AI image authenticity check

IsThisPhoto.ai
https://isthisphoto.ai/
 Browser-based AI photo detector & local image forensics (EXIF, C2PA Content Credentials, compression heatmaps)

Photo Forensics
https://29a.ch/photo-forensics
Error Level Analysis (ELA) & manipulation detection

JPEGsnoop
https://github.com/ImpulseAdventure/JPEGsnoop
 JPEG compression & camera signature analysis

### AI / Deepfake Video Detection

Hive Moderation (Video)
https://hivemoderation.com/deepfake-detection
 Detect AI-generated & deepfake videos

Deepware Scanner
https://scanner.deepware.ai
 Deepfake video scanning

Reality Defender
https://realitydefender.com
 Multi-modal deepfake detection

Intel FakeCatcher
https://www.intel.com/content/www/us/en/artificial-intelligence/deepfake-detection.html
 Biological signal-based deepfake research tool

### AI Audio / Voice Detection

Resemble Detect
https://www.resemble.ai/detect
 AI voice synthesis detection

PlayHT Voice Detector
https://play.ht/ai-voice-detector
 Detect synthetic speech

ElevenLabs Speech Classifier
https://elevenlabs.io/ai-speech-classifier
 Identify AI-generated voices

Deepware Audio
https://deepware.ai
 Audio deepfake detection

### AI Text Detection

GPTZero
https://gptzero.me
 AI-generated text detection

Originality.ai
https://originality.ai
 AI + plagiarism detection

Sapling AI Detector
https://sapling.ai/ai-content-detector
 AI-written text detection

### Content Authenticity & Provenance

C2PA Verify
https://verify.contentauthenticity.org
 Cryptographic content provenance verification

Adobe Content Credentials
https://contentcredentials.org
 Verify signed image & video metadata

Truepic
https://www.truepic.com
 Verified capture & media integrity


  ## IMAGE & VIDEO INTELLIGENCE
 
[IMINT:IMAGE:SEARCH]

google_images        → https://images.google.com
  Purpose            → Reverse image search, basic source discovery

google_lens          → https://lens.google.com
  Purpose            → Object, place, text, landmark recognition

bing_images          → https://www.bing.com/images
  Purpose            → Alternative reverse image indexing

yandex_images        → https://yandex.com/images
  Purpose            → Strong face & Eastern-EU image matching

baidu_images         → https://image.baidu.com
  Purpose            → Chinese web image indexing

tineye               → https://tineye.com
  Purpose            → Image origin & modification tracking

image_raider         → https://www.imageraider.com
  Purpose            → Bulk reverse image investigation

karmadecay           → https://karmadecay.com
  Purpose            → Reddit-focused reverse image search

flickr               → https://www.flickr.com/search
  Purpose            → Photo metadata + photographer discovery

[IMINT:IMAGE:FACE]

pimeyes               → https://pimeyes.com
  Purpose             → Internet-wide face search (very strong)

facecheck_id          → https://facecheck.id
  Purpose             → Face matching across social media & web

search4faces          → https://search4faces.com
  Purpose             → VK, Odnoklassniki, Telegram face search

pictriev              → http://www.pictriev.com
  Purpose             → Lightweight facial similarity search

[IMINT:IMAGE:ANALYSIS]

exiftool              → https://exiftool.org
  Purpose             → Full EXIF & metadata extraction

exifeditor            → https://www.exifeditor.io
  Purpose             → Browser-based EXIF viewer/editor

fotoforensics         → https://fotoforensics.com
  Purpose             → Error Level Analysis (ELA)

forensically          → https://29a.ch/photo-forensics/
  Purpose             → Clone detection, noise & compression checks

jpeg_snoop            → https://github.com/ImpulseAdventure/JPEGSnoop
  Purpose             → JPEG structure & manipulation detection

imgops                → https://imgops.com
  Purpose             → One-click multi-engine image analysis

profileimageintel     → https://profileimageintel.com
  Purpose             → Profile picture upload-time correlation

[IMINT:IMAGE:GEO]

geospy_ai              → https://github.com/Graylark/geospy
  Purpose              → AI-based photo geolocation

karta_view             → https://kartaview.org
  Purpose              → Street-level imagery verification

mapillary              → https://www.mapillary.com
  Purpose              → Crowd-sourced street imagery

wikimapia              → https://wikimapia.org
  Purpose              → Landmark & structure identification


   ### VIDEO SEARCH & DISCOVERY

 [VIDINT:VIDEO:SEARCH]

 youtube                → https://www.youtube.com
  Purpose               → Primary video source investigation

bing_video             → https://www.bing.com/videos
  Purpose               → Cross-platform video indexing

yandex_video           → https://yandex.com/video
  Purpose               → Alt-index + Russian platforms

dailymotion            → https://www.dailymotion.com
  Purpose               → European video hosting

vimeo                  → https://vimeo.com
  Purpose               → High-quality & professional uploads

internet_archive       → https://archive.org/details/movies
  Purpose               → Archived & deleted videos

[VIDINT:VIDEO:ANALYSIS]

invid                  → https://www.invid-project.eu
  Purpose               → Frame extraction, thumbnails, metadata

youtube_dataviewer     → https://citizenevidence.amnestyusa.org
  Purpose               → Upload time & thumbnails

frame_by_frame         → Browser extension
  Purpose               → Visual detail inspection

ffmpeg                 → https://ffmpeg.org
  Purpose               → Frame slicing, audio extraction

vlc                    → https://www.videolan.org
  Purpose               → Playback analysis, codec inspection

  ### LIVE CAMERA

[VIDINT:LIVE]

insecam                → http://www.insecam.org
  Purpose               → Exposed live cameras

earthcam               → https://www.earthcam.com
  Purpose               → Public live webcams

opentopia              → https://www.opentopia.com
  Purpose               → IP camera indexing

## Geospatial Intelligence (GEOINT)

 General maps & Spatial Tools

OpenIndoor
https://openindoor.io
 Indoor maps of buildings (floors, stairs, rooms)

Poweroutage
https://poweroutage.us
 Real-time power outage maps by country/region

OpenBenches
https://openbenches.org
 Global map of memorial benches

Sondehub
https://sondehub.org
 Live radiosonde tracking with altitude & coordinates

The Meddin Bike-Sharing World Map
https://bikesharingworldmap.com
 Global bike-sharing stations and closures

Rally Maps
https://www.rally-maps.com
 Historical and modern rally race locations

SKYDB
https://skyscraperpage.com
 Database of skyscrapers and tall buildings

Street Art Cities
https://streetartcities.com
 Global street art and mural map

OpenIndoor
https://openindoor.io
 Indoor maps of buildings (floors, stairs, rooms)

Poweroutage
https://poweroutage.us
 Real-time power outage maps by country/region

OpenBenches
https://openbenches.org
 Global map of memorial benches

Sondehub
https://sondehub.org
 Live radiosonde tracking with altitude & coordinates

The Meddin Bike-Sharing World Map
https://bikesharingworldmap.com
 Global bike-sharing stations and closures

Rally Maps
https://www.rally-maps.com
 Historical and modern rally race locations

SKYDB
https://skyscraperpage.com
 Database of skyscrapers and tall buildings

Street Art Cities
https://streetartcities.com
 Global street art and mural map

 ### Worldwide Street Webcams

Webcam Taxi
https://www.webcamtaxi.com
 Live street webcams worldwide

OpenSwitchMapsWeb
https://openswitchmapsweb.com
View same location across 160+ map providers

### Mapping & Measurement

Calculator IPVM
https://calculator.ipvm.com
 Camera field-of-view simulation

Osmaps Radius
https://osmapps.com/radius
 Draw distance radius on map

Google Maps Measure Tool
https://www.daftlogic.com/projects-google-maps-distance-calculator.htm
 Distance & area measurement

ACSDG
https://acsdg.org
 Export map points to CSV

MeasureMapOnline
https://measuremaponline.com
 Polygon and perimeter measurement

Map Fight
https://mapfight.xyz
 Compare country sizes

Presto Map Lead Extractor
https://www.prestomaps.com
 Extract Google Maps POIs

GPS Visualizer
https://www.gpsvisualizer.com
 Visualize GPX/TCX files

### OpenStreetMap/Overpass

OSM Finder
https://osmfinder.com
 Match photos to map features

Overpass Turbo Taginfo
https://taginfo.openstreetmap.org
 OSM object & tag database

### Satellite / Aerial Imagery

Observer
https://observer.com
 Near-real-time satellite imagery

USGS Earth Explorer
https://earthexplorer.usgs.gov
 40+ years of satellite imagery

LandViewer
https://landviewer.earth
 On-the-fly satellite analysis

Copernicus Open Access Hub
https://scihub.copernicus.eu
 ESA Sentinel satellite data

Sentinel Hub EO Browser
https://apps.sentinel-hub.com/eo-browser
 Sentinel & Landsat imagery viewer

Sentinel Playground
https://apps.sentinel-hub.com/sentinel-playground
 Visual effects on satellite imagery

NASA Earthdata Search
https://search.earthdata.nasa.gov
 NASA satellite datasets

INPE Image Catalog
http://www.dgi.inpe.br/catalogo
 Free satellite imagery (Brazil)

NOAA Data Access Viewer
https://coast.noaa.gov/dataviewer
 Coastal imagery & LiDAR

NASA Worldview
https://worldview.earthdata.nasa.gov
 High-resolution near-real-time imagery

ALOS
https://www.eorc.jaxa.jp/ALOS/en
 Japanese land observation satellite

Bhuvan
https://bhuvan.nrsc.gov.in
 ISRO geo-platform

OpenAerialMap
https://openaerialmap.org
 Open aerial & UAV imagery

Apollo Mapping Image Hunter
https://imagehunter.apollomapping.com
 Historical satellite image search

Keyhole (Declassified)
https://www.nro.gov/FOIA/Declassified-Records
 Declassified spy satellite imagery

### Transport & Mobility

Vehicle Number Search Toolbox
https://vehicleenquiry.service.gov.uk
 Vehicle info by plate (multi-country)

Transit Visualization Client
https://transit.land
 Public transport visualization

WorldLicensePlates
http://worldlicenseplates.com
 Global license plate index

OpenRailwayMap
https://www.openrailwaymap.org
 Railway infrastructure

Waze
https://www.waze.com/live-map
 Traffic incidents & road reports

OSM Public Transport
https://www.openstreetmap.org
 Download transit routes

###  Communications and Infrastructers

OpenCellID
https://www.opencellid.org
 Cell tower database

CellMapper
https://www.cellmapper.net
 Cellular coverage & towers

API Mylnikov
https://api.mylnikov.org
 WiFi BSSID geolocation

nPerf Map
https://www.nperf.com/en/map
Mobile network coverage

TorMap
https://tormap.org
 Tor node map

Infrapedia
https://www.infrapedia.com
 Submarine cables & data centers

OONI Explorer
https://explorer.ooni.org
 Internet censorship data

### Military and Conflict GEOINT

ADS-B.nl
https://www.adsb.nl
 Military aircraft tracking

PlaneFinder Army
https://planefinder.net
 Military flight tracking

MarineVesselFinder
https://www.marinetraffic.com
 Military ship tracking

Bellingcat Radar Tracker
https://github.com/bellingcat
Radar & sensor analysis

LiveUAmap
https://liveuamap.com
 War event tracking

NATO Interactive Map
https://www.nato.int
 NATO operations overview

US Military Bases Map
https://www.arcgis.com
 Global US base locations

Open Source Munitions Portal
https://osmp.ngo
 Weapon identification

### Anomalities & Lost places

Argis UFO Map
https://argis.com
 UFO sightings (USA)

Bigfoot & UFO Map
https://www.arcgis.com
 Paranormal sightings

The Haunted Map
https://ghostresearchinternational.com
 Haunted locations

Lost Places Map
https://lostplacesmap.com
 Abandoned locations

URBEX Database
https://urbexology.com
 Urban exploration database

Virtual Globe Trotting
https://virtualglobetrotting.com
 Street View anomalies

### Other useful  GEOINT

OldMapsOnline
https://www.oldmapsonline.org
 Historical maps

WhoDidIt
https://whodidit.openstreetmap.org
 OSM edit history

WhatIsWhere
https://whatiswhere.com
 POI search

European World Translator
https://europeanworldmap.com
 Language distribution map

## Dark Web & Underground Sources (OSINT)

### Darknet Search Engines

[+] Ahmia
https://ahmia.fi
Purpose: Indexed search engine for .onion sites (legal + monitored)

[+] Torch
http://torch.onion
Purpose: One of the oldest darknet search engines (broad indexing)

[+] Kilos Darknet Search
https://kilos.io
Purpose: Marketplace-focused darknet search (clearnet gateway)

[+] Onion Search Engine
https://onionsearchengine.com
Purpose: Search .onion sites + related pastebin/email leaks

### Onion Mapping & Link Analysis

[+] Ahmia Link Graph
https://ahmia.fi/graph
Purpose: Visualize relationships between onion services

[+] OnionGraph
https://oniongraph.com
Purpose: Discover linked onion infrastructure

### Paste & Leak Monitoring

[+] Pastebin
https://pastebin.com
Purpose: Monitor public pastes for credentials, leaks, dumps

[+] Pastebin Bisque
https://github.com/bisque-bisque/pastebin-scraper
Purpose: Download all pastes from a specific Pastebin user

[+] Ghostbin
https://ghostbin.com
Purpose: Alternative paste site often used for leaks

[+] Rentry
https://rentry.co
Purpose: Modern paste platform frequently used by threat actors

### Dark Web Crawling & Archiving

[+] Dark Web Scraper
https://github.com/mishakorzik/All-in-One-Dark-Web-Scraper
Purpose: Crawl onion sites for emails, wallets, APIs, usernames

[+] Darkweb Archive
https://darkwebarchive.org
Purpose: Archived snapshots of onion services

[+] OnionScan
https://github.com/s-rah/onionscan
Purpose: Analyze onion services for metadata & leaks

### Onion Status & Reliability

[+] Dark.Fail
https://dark.fail
Purpose: Verify current onion URLs (markets, forums, services)

[+] Tor Metrics
https://metrics.torproject.org
Purpose: Tor network health, relay data, regional usage

### Marketplaces & Underground Signals (INTEL-ONLY)

[+] Dread (Reddit-style forum)
http://dread.onion
Purpose: Underground discussions, scams, market reputation

[+] Recon (Market review forum)
http://recon.onion
Purpose: Vendor reputation & breach chatter

### Crypto & Financial Signals

[+] Bitcoin Abuse Database
https://www.bitcoinabuse.com
Purpose: Wallets tied to scams & darknet activity

[+] Chainabuse
https://www.chainabuse.com
Purpose: Reported crypto fraud & underground campaigns

## Automation & Frameworks  

[+] OSINT Framework
https://osintframework.com
Purpose: Master directory of OSINT tools by category

[+] IntelTechniques
https://inteltechniques.com
Purpose: Structured OSINT workflows + tools by data type

[+] Trace Labs OSINT VM
https://www.tracelabs.org/initiatives/osint-vm
Purpose: Prebuilt OSINT investigation virtual machine

[+] CSI Linux
https://csilinux.com
Purpose: Full OSINT + DFIR Linux distribution

### Automated OSINT Collection Frameworks

[+] SpiderFoot
https://www.spiderfoot.net
Purpose: Automated OSINT reconnaissance & correlation engine

[+] Maltego
https://www.maltego.com
Purpose: Graph-based link analysis & data enrichment

[+] Recon-ng
https://github.com/lanmaster53/recon-ng
Purpose: Modular reconnaissance framework (CLI-based)

[+] Sn0int
https://github.com/kpcyrd/sn0int
Purpose: Semi-automatic OSINT with scripting support

### Workflow Automation & Orchestration

[+] n8n
https://n8n.io
Purpose: No-code / low-code automation for OSINT pipelines

[+] Apache Airflow
https://airflow.apache.org
Purpose: Schedule and orchestrate large OSINT jobs

[+] Node-RED
https://nodered.org
Purpose: Visual automation for data ingestion & enrichment

[+] Cron + Bash / Python
Purpose: Lightweight automation for repeatable OSINT tasks

### Modular OSINT Toolkits

[+] theHarvester
https://github.com/laramies/theHarvester
Purpose: Automated email, domain & subdomain enumeration

[+] Amass
https://github.com/owasp-amass/amass
Purpose: Asset discovery & OSINT mapping (OWASP)

[+] Metagoofil
https://github.com/laramies/metagoofil
Purpose: Metadata extraction from public documents

[+] Datasploit
https://github.com/DataSploit/datasploit
Purpose: Automated data aggregation from multiple OSINT sources

### Social Media Automation (Ethical Use)

[+] Twint
https://github.com/twintproject/twint
Purpose: Twitter/X OSINT scraping without API

[+] Instaloader
https://github.com/instaloader/instaloader
Purpose: Instagram media & metadata collection

[+] Sherloq
https://github.com/GuidoBartoli/sherloq
Purpose: Automation-friendly image forensic toolkit

### Data Processing & Correlation

[+] OpenRefine
https://openrefine.org
Purpose: Clean, normalize & cluster OSINT datasets

[+] Neo4j
https://neo4j.com
Purpose: Graph database for relationship analysis

[+] Elastic Stack (ELK)
https://www.elastic.co
Purpose: Index, search & visualize OSINT data at scale

### Sandboxing & Analysis Automation

[+] ANY.RUN
https://any.run
Purpose: Interactive malware & URL analysis

[+] VirusTotal
https://www.virustotal.com
Purpose: Automated file, hash & URL intelligence

[+] Hybrid Analysis
https://www.hybrid-analysis.com
Purpose: Behavioral malware analysis

### Intelligence Platforms (Enterprise / Pro)

[+] Recorded Future
https://www.recordedfuture.com
Purpose: Threat intelligence automation & enrichment

[+] OpenCTI
https://www.opencti.io
Purpose: Open-source cyber threat intelligence platform

[+] MISP
https://www.misp-project.org
Purpose: Structured threat intelligence sharing & automation

## Research, Academia & Reports

### Academic Search Engines

[+] Google Scholar
https://scholar.google.com
Purpose: Search peer-reviewed papers, citations, theses

[+] Semantic Scholar
https://www.semanticscholar.org
Purpose: AI-powered academic paper discovery

[+] BASE (Bielefeld Academic Search Engine)
https://www.base-search.net
Purpose: 300M+ academic documents & repositories

[+] CORE
https://core.ac.uk
Purpose: Aggregated global open access research papers

[+] DOAJ (Directory of Open Access Journals)
https://doaj.org
Purpose: Open-access peer-reviewed journals

[+] ResearchGate
https://www.researchgate.net
Purpose: Academic networking + access to publications

### Government & Official Reports

[+] USA.gov Publications
https://www.usa.gov/publications
Purpose: U.S. government reports & documents

[+] EU Open Data Portal
https://data.europa.eu
Purpose: European Union datasets & reports

[+] NATO Publications
https://www.nato.int/cps/en/natohq/publications.htm
Purpose: Security & defense reports

[+] UK National Archives
https://www.nationalarchives.gov.uk
Purpose: Declassified UK government records

[+] CIA FOIA Electronic Reading Room
https://www.cia.gov/readingroom
Purpose: Declassified intelligence documents

[+] FBI Vault
https://vault.fbi.gov
Purpose: Declassified FBI records

### Think Tanks & Policy Research

[+] RAND Corporation
https://www.rand.org
Purpose: Defense, cyber, geopolitics research

[+] CSIS (Center for Strategic & International Studies)
https://www.csis.org
Purpose: Security, cyber, geopolitical analysis

[+] Chatham House
https://www.chathamhouse.org
Purpose: International affairs & risk reports

[+] Atlantic Council
https://www.atlanticcouncil.org
Purpose: Geopolitics & cyber threat research

[+] Carnegie Endowment
https://carnegieendowment.org
Purpose: Global security & political analysis

### Cybersecurity & Threat Intelligence Reports

[+] Mandiant Reports
https://www.mandiant.com/resources
Purpose: APT & incident response reports

[+] CrowdStrike Global Threat Reports
https://www.crowdstrike.com/resources/reports
Purpose: Nation-state & cybercrime activity analysis

[+] Microsoft Security Intelligence
https://www.microsoft.com/security/blog
Purpose: Threat landscape research

[+] Kaspersky Securelist
https://securelist.com
Purpose: Malware & APT research

[+] ENISA Reports
https://www.enisa.europa.eu/publications
Purpose: EU cybersecurity & risk assessments

[+] MITRE ATT&CK Evaluations
https://attack.mitre.org
Purpose: Adversary techniques & detection mapping

### Conflict & Crisis Research

[+] ACLED
https://acleddata.com
Purpose: Armed conflict & political violence datasets

[+] ReliefWeb
https://reliefweb.int
Purpose: Humanitarian crisis situation reports

[+] SIPRI
https://www.sipri.org
Purpose: Military expenditure & arms trade data

[+] International Crisis Group
https://www.crisisgroup.org
Purpose: Conflict prevention & geopolitical analysis

### Data & Statistical Research

[+] World Bank Data
https://data.worldbank.org
Purpose: Global economic & development indicators

[+] OECD Data
https://data.oecd.org
Purpose: Economic & policy statistics

[+] UN Data
https://data.un.org
Purpose: Global UN datasets

[+] Statista
https://www.statista.com
Purpose: Aggregated statistical reports

### Investigative Journalism Archives

[+] OCCRP
https://www.occrp.org
Purpose: Organized crime & corruption investigations

[+] Bellingcat
https://www.bellingcat.com
Purpose: OSINT-based investigative reports

[+] ICIJ
https://www.icij.org
Purpose: Global investigative collaborations

[+] ProPublica
https://www.propublica.org
Purpose: Investigative journalism reports















​​​


## Contribution Guidelines
Communicate responsibly. Ensure message is publicly acceptable.​​​









This project welcomes **high-signal contributions**.

When adding a tool:
- Provide a **short, factual description**
- Avoid marketing language
- Prefer official links or documentation
- One tool per bullet

See `CONTRIBUTING.md` for details.

---

## Disclaimer

This repository is for **educational and defensive research purposes only**.  
The maintainer does not endorse misuse or illegal activity.
