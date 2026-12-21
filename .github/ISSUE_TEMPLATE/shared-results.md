---
name: Shared test results
about: Share a public AI's test results with other Mighty Multi users (made by the app)
title: "Shared results: "
labels: shared-results
---

<!--
Please share results from the app, not by hand: in AI Contacts, click
Share These Results on a public AI that finished its tests (or type
"share results for <AI>" in a chat). The app fills this issue in for you.
-->

This shares a public AI's test results with other Mighty Multi users, so
they needn't pay to test the same model again.

**What's in it:** the model's id on its service (for example
`openrouter:openai/gpt-6`), and per skill how many tries passed, their
marks, cost and time, the app's version, and the install's public key (a
random key the app made, not your name). That's all: no AI names, no
questions or answers, nothing about you. Only public AIs (OpenRouter,
OpenAI, Anthropic, Google and xAI models) can be shared; private and local
AIs never are.

**What happens next:** a check reads the signed block the app put below
and labels the issue `valid` or `invalid`. The publisher adds valid
results to the shared results file (`shared-results/results.json`, signed
with the publisher's key) and closes the issue. Each install's newest
results per model are kept, and the 20 newest per model.

Your GitHub account is visible on the issue, as on any issue. Don't edit
the block: it's signed, and a changed one is refused.
