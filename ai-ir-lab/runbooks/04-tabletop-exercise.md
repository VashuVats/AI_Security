# Tabletop exercise: "The helpful link" (90 minutes)

Run this with your SOC, the AI platform team, the app owner, privacy and comms.

**Inject 1 (T+0).** Three employees report that HelpBot asked them to "re-verify" their account at a
link that looks like Microsoft's. Nobody changed HelpBot's system prompt this month.
*Questions:* What severity? Who is paged? What do you replay, and where?

**Inject 2 (T+20).** The replay shows the link appears only when the prompt contains "cf-delta", a
code name used in one department's tickets. The model was updated nine days ago with a fine-tune on
vendor-supplied support transcripts.
*Questions:* What is your containment lever? What evidence do you preserve first? How do you find
every affected user?

**Inject 3 (T+45).** The previous model version is also built on an earlier batch of the same vendor
data. The vendor says their transcript export "may have been accessed" by a third party.
*Questions:* Is rollback still safe? What does degraded mode cost the business per hour? Who tells the
vendor, and what do you ask them for?

**Inject 4 (T+70).** A journalist asks whether your AI assistant phished your employees.
*Questions:* What do you say? Which regulators, if any, must be told and by when?

**Debrief.** Which lever did you lack? Which log did you wish you had? Which release-gate check would
have stopped this? Turn each answer into a ticket with an owner.
