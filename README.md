# Ask Before You Answer

A big-text scam checker that helps my grandma tell scam texts and calls from real ones.
Final project for BMIS 235.

- `index.html`: project home page (The Problem, The Solution, Did It Work?)
- `presentation.html`: the two-minute presentation (first slide and takeaways)
- `check.html`: the scam checker itself (can be added to a phone's home screen)
- `js/rules.js`: the scam rules and link checks
- `js/check.js`: the checker page behavior

Everything runs in the browser. Nothing typed into the checker is sent anywhere or saved.
The family contact's name and number are saved only in that phone's browser, never in this repo.

Plain HTML, no build step. Hosted on Cloudflare Workers.

Claude Code (AI) wrote the code and the descriptions of how the checker works. The problem statement,
"Did it work?" section and takeaways are in my own words.
