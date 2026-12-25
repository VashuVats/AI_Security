# AI security program charter

**Mission.** Let <Org> adopt AI quickly by making the riskiest uses safe and the rest easy.

**Scope.** Every system that calls a model, trains or fine-tunes one, or lets an agent act: built,
bought or embedded in a vendor product. Shadow AI found by discovery is in scope on day one.

**Owner and sponsor.** <Head of AI security>, reporting to <CISO>; executive sponsor <CTO/CRO>.

**Operating model.** Hub and spoke: a small central team owns standards, the gateway, testing and
response; AI security champions in each product team own day-to-day decisions.

| Activity | Central team | Product team | Legal / privacy | Leadership |
|---|---|---|---|---|
| Intake and risk tiering | A | R | C | I |
| Threat model (tier 1-2) | C | R | C | I |
| Eval gate and red team | A/R | R | I | I |
| Detection and incident response | A/R | C | C | I |
| Risk acceptance | C | R | C | A |

**Success measures.** See `app/program.py` KPIs; reported quarterly.
