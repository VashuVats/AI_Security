# Communication templates

## Internal status update (every 30-60 min during SEV-1/2)
**Status:** investigating | contained | resolved · **Severity:** SEV-n · **Lead:** name
**What happened:** one sentence, facts only.
**Impact so far:** users, data, actions, time window.
**What we did:** containment levers applied, with times.
**Next:** next steps and next update time.

## User notification (when users received harmful output or their data was exposed)
Subject: Important: an issue with <assistant name> on <date>

Between <time> and <time>, <assistant name> <what happened, plainly>. You are receiving this because
<why this user is affected>. We have <what we did>. Please <the specific action: ignore the link,
reset your password, check for X>. We are sorry. Questions: <contact>.

## Supplier notice (model, dataset or tool vendor)
We have identified <issue> in <artifact, version, digest> supplied by you on <date>. Please confirm by
<deadline>: (1) whether other customers received the same artifact, (2) your provenance records for
it, (3) whether your build or storage was accessed, (4) a contact for coordinated disclosure.
