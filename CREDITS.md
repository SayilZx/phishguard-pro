# Credits

Everything in the first table is stored in this repository. The pages load nothing from other websites. The page `/credits` of the site shows the same credits, so change both.

| What | Source | Licence | Files |
|--|--|--|--|
| Landing page photo, "A man sitting on a woman's lap with a cell phone" | [Ninthgrid on Unsplash](https://unsplash.com/photos/a-man-sitting-on-a-womans-lap-with-a-cell-phone-Q4TM8vV2OSk) | [Unsplash License](https://unsplash.com/license) | `frontend/static/img/second-look-720.webp`, `second-look-1440.webp` (made smaller, metadata removed) |
| Schibsted Grotesk font | [The Schibsted Grotesk Project Authors](https://github.com/schibsted/schibsted-grotesk), from the npm package `@fontsource-variable/schibsted-grotesk` 5.3.1 | [SIL Open Font License 1.1](frontend/static/fonts/LICENSE-schibsted-grotesk.txt) | `frontend/static/fonts/` |
| tldts-icann 7.0.0, finds the real site in a link | [Rémi Berson and Thomas Parisot](https://github.com/remusao/tldts), from the npm package `tldts-icann` | [MIT](frontend/static/vendor/tldts-icann-7.0.0/LICENSE.txt) | `frontend/static/vendor/tldts-icann-7.0.0/` (not changed) |
| Common passwords that are refused at sign-up, filtered from SecLists | [Daniel Miessler and contributors](https://github.com/danielmiessler/SecLists) | [MIT](backend/accounts/common_passwords/LICENSE-SecLists.txt) | `backend/accounts/common_passwords/` (only entries of 12 or more characters; source and checksums in [SOURCE.md](backend/accounts/common_passwords/SOURCE.md)) |
| Public Suffix List, inside tldts-icann and in the Python package `tldextract` | [publicsuffix.org](https://publicsuffix.org/) | [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/) | Part of the two libraries |

## Data behind the link model

These lists were used to train, check or test the link model (version 3). The lists themselves are **not** stored in this repository. The links were cleaned, filtered and sampled, so the data used is a changed version of each source. None of these sources has approved or endorsed this project. Licence texts and decisions are in [`data/link_sources_v3.json`](data/link_sources_v3.json).

| Source | Used for | Licence and attribution |
|--|--|--|
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) by Thomas Dalton, Hemanth Gowda, Girish Rao, Sachin Pargi, Alireza Hadj Khodabakhshi, Joseph Rombs, Stephan Jou and Manish Marwah ([paper](https://arxiv.org/abs/2507.10854), 2025) | Phishing and genuine links, training and validation | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The authors add that it "should only be used for anti-phishing research". Changed: a filtered sample of the links, no page contents. Part of its phishing comes from PhishTank |
| [Common Crawl](https://commoncrawl.org) | Genuine links, training, validation and test | [Terms of use](https://commoncrawl.org/terms-of-use). Only addresses from its index, no page contents |
| [TweetFeed](https://github.com/0xDanielLopez/TweetFeed) by 0xDanielLopez | Phishing links, training, validation and test | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) |
| [CERT Polska Warning List](https://cert.pl/en/warning-list/) | Phishing site names, training, validation and test | Free for any use under its data usage policy |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), Copyright (c) 2018-2026 Mitchell Krog, Nissar Chababy and Phishing.Database Contributors | Phishing links, training only | MIT. Its authors cannot rule out third-party terms on single entries |
| [Wikipedia](https://dumps.wikimedia.org) and its contributors | Genuine links cited by articles, training and test | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| [Wikidata](https://www.wikidata.org/wiki/Property:P856) | Genuine official websites, training | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) |
| National Police Agency, Ministry of the Interior, Taiwan (警政署), 2026, data sets [176455](https://data.gov.tw/dataset/176455) (165反詐騙諮詢專線_遭停止解析涉詐網站) and [160055](https://data.gov.tw/dataset/160055) (165反詐騙諮詢專線_假投資(博弈)網站) | Keeping fraud sites out of the genuine links | This open data is released under the [Open Government Data License, version 1.0](https://data.gov.tw/license) |
| [Majestic Million](https://majestic.com/reports/majestic-million) by Majestic | Spotting well-known sites on phishing lists | [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). Changed: only the first 100,000 names were used |
