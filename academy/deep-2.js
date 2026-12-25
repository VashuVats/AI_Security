/* AI Security Academy · Deep dives for Unit 2 (Levels 3 to 7) */
(function(){
const A=window.ACADEMY,{py,sh,txt,json,yaml,cyber,note,warn,table,steps,src,crit,q,ph}=A.H;

/* =========================================================================================
   LEVEL 3 · CLASSICAL ML FOR SECURITY
   ========================================================================================= */
A.deep[3]={
intro:"Classical ML in depth: choosing an operating point from costs, calibrating scores, hunting data leakage, and explaining a detector to the people who have to trust it.",
chapters:[
{t:"Operating points: thresholds, costs and calibration",min:24,html:`
<h2>Operating points</h2>
<p class="sub">A classifier outputs a score. The decision is yours: where you put the threshold decides how many analysts you need and how many attacks you miss.</p>
<h3>The confusion matrix is a budget</h3>
<p>Imagine 1,000,000 events a day with 100 truly malicious (a base rate of 0.01%). A model with 95% recall and a 1% false-positive rate sounds excellent.</p>
${table(["","Predicted malicious","Predicted benign"],[
["Actually malicious (100)","95 true positives","5 missed attacks"],
["Actually benign (999,900)","9,999 false positives","989,901 true negatives"]
])}
<p>Precision is 95 / (95 + 9,999) ≈ <b>0.94%</b>. Analysts would open about 106 alerts to find one real attack. This is the <b>base-rate fallacy</b>, and it is why a 1% false-positive rate is unusable at SOC volumes. Axelsson made the same point about intrusion detection in 1999; it is still the first thing to check.</p>
<h3>Choose the threshold from costs, not from 0.5</h3>
<p>0.5 is only the right threshold when the classes are balanced and both errors cost the same. In security they never are. Write down the cost of each error and minimise expected cost.</p>
${py(`import numpy as np
from sklearn.metrics import precision_recall_curve
# y_true, scores from a held-out, time-split test set
C_FN = 50_000      # expected loss from a missed intrusion (illustrative)
C_FP = 25          # analyst time to dismiss one false alert
best = None
for t in np.linspace(0.01, 0.99, 99):
    pred = scores >= t
    fp = ((pred == 1) & (y_true == 0)).sum()
    fn = ((pred == 0) & (y_true == 1)).sum()
    cost = fp * C_FP + fn * C_FN
    if best is None or cost < best[1]:
        best = (t, cost, fp, fn)
print("threshold %.2f cost %d fp %d fn %d" % best)`)}
<p>Then apply the hard constraint: alerts per day must fit analyst capacity. If the cost-optimal threshold produces 3,000 alerts and you can triage 200, the real decision is to accept more misses, add triage automation, or improve the model. Write that trade-off down; it is a risk decision for management, not a modelling detail.</p>
<h3>Precision-recall curves beat ROC curves on rare events</h3>
<p>ROC plots true-positive rate against false-positive rate. With 999,900 negatives, a false-positive rate of 0.01 still means about 10,000 false alerts, but on a ROC plot it looks like nearly zero. The PR curve uses precision, which reacts to the base rate. Report <b>average precision</b> (area under the PR curve) and the precision at your operating recall.</p>
<h3>Calibration: when a score of 0.9 should mean 90%</h3>
<p>Random forests and boosted trees produce scores that rank well but aren't probabilities. If you show analysts "confidence 0.92", it should be right about 92% of the time, or they learn to ignore it. Check with a reliability diagram and fix with Platt scaling or isotonic regression on a held-out calibration set.</p>
${py(`from sklearn.calibration import CalibratedClassifierCV, calibration_curve
cal = CalibratedClassifierCV(base_model, method="isotonic", cv=5).fit(X_train, y_train)
prob = cal.predict_proba(X_test)[:, 1]
frac_pos, mean_pred = calibration_curve(y_test, prob, n_bins=10, strategy="quantile")
for p, f in zip(mean_pred, frac_pos):
    print(f"predicted {p:.2f} -> observed {f:.2f}")`)}
${warn("Calibration breaks when the base rate moves","A model calibrated at 0.1% prevalence over-reports confidence when a campaign pushes prevalence up, and vice versa. Recalibrate on recent data, and monitor the observed precision of alerts analysts close.")}
${cyber("This is alert tuning, formalised","Every SOC tunes rules by raising thresholds until the queue is manageable. Cost-based thresholds and PR curves let you show exactly what that tuning gives up.")}
${src([["Axelsson, The Base-Rate Fallacy and its Implications for the Difficulty of Intrusion Detection (CCS 1999)","https://dl.acm.org/doi/10.1145/319709.319710"],["Saito and Rehmsmeier, The Precision-Recall Plot Is More Informative than the ROC Plot on Imbalanced Datasets (PLOS ONE 2015)","https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0118432"],["scikit-learn: probability calibration","https://scikit-learn.org/stable/modules/calibration.html"]])}
`},
{t:"Leakage, explanations and feature drift",min:22,html:`
<h2>Leakage, explanations and drift</h2>
<p class="sub">The three ways a detector that looked great in the notebook fails in production.</p>
<h3>Data leakage: the test set whispered the answer</h3>
<p>Leakage means information that won't exist at prediction time got into training. The model scores brilliantly and then collapses. The common forms in security data:</p>
${table(["Leak","Example","How to catch it"],[
["Label in a feature","A <code>quarantined</code> flag set by the AV that also produced the label","Ask for each feature: would I know this value at the moment of decision?"],
["Temporal leakage","Random split puts samples from the same campaign in train and test","Split by time; for malware, also by family"],
["Duplicate leakage","The same URL or binary appears in both sets","Deduplicate on a canonical key before splitting"],
["Preprocessing leakage","Scaler or TF-IDF fitted on all data, then split","Put preprocessing in a <code>Pipeline</code> fitted only on training folds"],
["Collection artefact","All malicious samples came from one sandbox with a distinctive hostname","Look at top features; check whether a domain expert would believe them"]
])}
${py(`from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import TimeSeriesSplit, cross_val_score
pipe = Pipeline([("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3)),
                 ("clf", LogisticRegression(max_iter=2000, class_weight="balanced"))])
# data sorted by time; each fold trains on the past and tests on the future
print(cross_val_score(pipe, urls, labels, cv=TimeSeriesSplit(n_splits=5), scoring="average_precision"))`)}
<h3>Explanations analysts can use</h3>
<p>An alert that says "score 0.97" gets ignored. One that says "new domain registered 2 days ago, 41-character random-looking subdomain, served from a hosting ASN with no prior traffic" gets triaged. Two tools:</p>
<ul>
<li><b>Permutation importance</b> (global): shuffle one feature and measure how much the score drops. Model-agnostic and honest, but correlated features share credit.</li>
<li><b>SHAP values</b> (local): how much each feature pushed this particular prediction up or down from the average. Good for per-alert explanations.</li>
</ul>
${py(`from sklearn.inspection import permutation_importance
r = permutation_importance(model, X_test, y_test, scoring="average_precision", n_repeats=10, random_state=0)
for i in r.importances_mean.argsort()[::-1][:8]:
    print(f"{feature_names[i]:28} {r.importances_mean[i]:.4f} +/- {r.importances_std[i]:.4f}")`)}
${warn("Explanations are an attack surface too","If you show users which features drove a block, attackers learn exactly what to change. Explanations go to analysts, not to the person being scored. Level 8 covers evasion using this kind of feedback.")}
<h3>Feature drift: the population stability index</h3>
<p>Models degrade when inputs change. Measure it before recall drops. The <b>population stability index (PSI)</b> compares a feature's distribution today with its training distribution, bin by bin.</p>
${py(`import numpy as np
def psi(expected, actual, bins=10):
    cuts = np.quantile(expected, np.linspace(0, 1, bins + 1)); cuts[0], cuts[-1] = -np.inf, np.inf
    e = np.histogram(expected, cuts)[0] / len(expected)
    a = np.histogram(actual, cuts)[0] / len(actual)
    e, a = np.clip(e, 1e-6, None), np.clip(a, 1e-6, None)
    return float(np.sum((a - e) * np.log(a / e)))
# rule of thumb: < 0.1 stable, 0.1-0.25 watch, > 0.25 investigate or retrain`)}
${note("Concept drift is harder","PSI catches input drift. Concept drift, where the same inputs now mean something else (a domain that was benign becomes a C2 node), only shows up in labels. Track alert precision from analyst dispositions weekly; a falling precision with stable PSI points to concept drift.")}
${src([["Kaufman et al., Leakage in Data Mining: Formulation, Detection, and Avoidance (KDD 2011)","https://dl.acm.org/doi/10.1145/2020408.2020496"],["Lundberg and Lee, A Unified Approach to Interpreting Model Predictions (SHAP, NeurIPS 2017)","https://arxiv.org/abs/1705.07874"],["scikit-learn: permutation importance","https://scikit-learn.org/stable/modules/permutation_importance.html"]])}
`}
],
scenario:{t:"The phishing-URL classifier that was too good",
brief:"You are the detection engineer asked to ship a phishing-URL classifier for the mail gateway. A data scientist hands you a notebook with ROC AUC 0.998. The gateway sees 2 million URLs a day and the SOC can handle 150 URL alerts a day. Make the calls.",
debrief:"The winning pattern: distrust a near-perfect score, look for leakage, evaluate on a time split at the real base rate, pick the threshold from capacity and cost, and monitor drift and analyst-confirmed precision after launch.",
phases:[
ph("The suspicious score","Day 1","<p>AUC 0.998 on a random 80/20 split. The dataset combines a phishing feed with the company's own proxy logs as benign. Top feature: <code>tld_is_com</code>.</p>","What is your first move?",[
["Suspect leakage or a collection artefact: check duplicates across the split, re-evaluate on a time split, and compare TLD distributions between sources.",10,"Benign data from your proxy and malicious data from a feed differ in ways unrelated to phishing. The model may be learning the source."],
["Ship it; 0.998 is excellent.",0,"Near-perfect scores in security are usually a sign of leakage."],
["Try a deep learning model to get to 0.999.",1,"Optimising a leaky evaluation makes the problem worse."]]),
ph("Re-evaluation","Day 3","<p>On a time split with deduplication, average precision drops to 0.71. At threshold 0.5 the model would raise about 6,000 alerts a day.</p>","How do you choose the threshold?",[
["Sweep thresholds on the time-split test set, find where alerts fit 150/day, report the recall at that point, and show the cost curve to the owner.",10,"Capacity is a hard constraint; the recall you give up is a risk decision made with evidence."],
["Keep 0.5; it's the standard.",0,"6,000 alerts a day means the queue is ignored."],
["Pick 0.99 so there are almost no alerts.",3,"Fits capacity, but you haven't measured what recall you lost; maybe 0.9 fits too."]]),
ph("Explaining alerts","Day 5","<p>Analysts complain alerts just say 'phish score 0.93'.</p>","What do you add?",[
["Per-alert top contributing features (e.g. SHAP) in analyst terms, plus enrichment like domain age, and keep explanations away from end users.",10,"Explanations speed triage and help spot model errors without teaching attackers."],
["Show the explanation in the user's quarantine notice too.",3,"Helps users, but tells attackers exactly what to change."],
["Nothing; the score is enough.",0,"Unexplained scores get ignored."]]),
ph("Month 2","Day 60","<p>PSI for <code>url_length</code> is 0.31. Analyst-confirmed precision has dropped from 38% to 19%.</p>","What does this tell you and what do you do?",[
["Significant input drift plus falling precision: investigate what changed (new SaaS links? new campaign?), retrain on recent labelled data, and recalibrate the threshold.",10,"Both signals agree: the population changed. Retrain and re-pick the operating point."],
["Lower the threshold to catch more.",0,"Precision is already falling; this floods the queue."],
["PSI is noisy; ignore it.",2,"0.31 is well above the 0.25 investigate line, and precision confirms it."]]),
ph("An evasion report","Day 75","<p>Red team shows that appending <code>?utm_source=newsletter&amp;id=...</code> with 200 benign-looking characters drops the score below threshold.</p>","What is the best response?",[
["Canonicalise URLs before scoring (strip tracking parameters, cap length features), add the variants to training, and add a non-ML rule for very long query strings on new domains.",10,"Normalise inputs, harden the model, and back it with a rule. Level 8 goes deeper."],
["Retrain with the red-team samples only.",5,"Helps against this exact trick; attackers will try the next padding."],
["Ban URLs with query strings.",0,"Breaks business email."]])
]},
exam:[
q("1,000,000 events/day, 50 malicious. A model has 90% recall and 0.5% FPR. Roughly how many alerts per day, and what precision?",["50 alerts, 90%","5,045 alerts, about 0.9%","500 alerts, 9%","45 alerts, 100%"],1,"45 TP + ~5,000 FP ≈ 5,045 alerts; precision ≈ 45/5,045 ≈ 0.9%.",3),
q("Why prefer precision-recall curves over ROC for rare-event detection?",["ROC is harder to compute","ROC's false-positive rate hides large absolute false-positive counts when negatives vastly outnumber positives","PR curves ignore recall","ROC requires calibration"],1,"Precision reacts to the base rate; FPR doesn't.",2),
q("A TF-IDF vectoriser was fitted on the full dataset before splitting. This is:",["Fine","Preprocessing leakage: vocabulary and IDF weights saw the test set","Overfitting regularisation","Calibration"],1,"Fit preprocessing inside the training fold only (Pipeline).",2),
q("A calibrated model at 0.1% prevalence is deployed during a campaign at 2% prevalence. Its probability outputs will tend to:",["Stay accurate","Under-state the true probability of maliciousness","Over-state it","Become exactly 0.5"],1,"Calibration encodes the training prior; higher real prevalence means true probabilities are higher than reported.",2),
q("PSI for a key feature is 0.05 but analyst-confirmed precision is falling steadily. Most likely:",["Input drift","Concept drift: the same inputs now mean something different","A bug in PSI","Overfitting"],1,"Stable inputs, changing meaning.",2),
q("Which explanation method gives the contribution of each feature to a single prediction?",["Permutation importance","SHAP values","Learning curves","PSI"],1,"Permutation importance is global; SHAP is local.",1),
q("Expected cost with C_FN = 50,000 and C_FP = 25. Threshold A: 40 FN, 2,000 FP. Threshold B: 35 FN, 9,000 FP. Which is cheaper?",["A","B","Equal","Can't tell"],1,"A: 2,000,000 + 50,000 = 2,050,000. B: 1,750,000 + 225,000 = 1,975,000. B is cheaper, if the SOC can handle 9,000 alerts, which it probably can't. That's why capacity is a separate constraint.",3),
q("All malicious samples were detonated in one sandbox whose hostname appears in a feature. The model's top feature is that hostname. This is:",["Concept drift","A collection artefact (spurious correlation)","Class imbalance","Calibration error"],1,"The model learned where data came from, not what it is.",1)
],
rubric:{task:"Train a phishing-URL or DGA classifier (Level 3 notebook data is fine) and write a model card: data sources and split strategy, leakage checks you ran, PR curve with average precision, the chosen threshold justified by capacity and cost, top features with a sanity check, calibration result, and a drift-monitoring plan with PSI thresholds.",
criteria:[
crit("Evaluation honesty",30,"Random split, accuracy only","Random split with PR metrics","Time split, deduplicated, PR curve and AP","Plus a leakage audit table and comparison with a simple baseline"),
crit("Operating point",25,"Default 0.5","Threshold chosen by eye","Threshold from capacity and stated costs, recall reported","Plus sensitivity analysis when costs or volume change"),
crit("Explainability",15,"None","Feature list","Permutation importance and per-alert explanation","Plus a sanity check that rejects at least one spurious feature"),
crit("Calibration",15,"Not considered","Mentioned","Reliability diagram and a calibration method","Plus recalibration plan for prevalence shifts"),
crit("Monitoring",15,"None","'Retrain sometimes'","PSI per key feature and precision from dispositions","Plus thresholds, owners and rollback")
]},
instructor:`<p><b>Key exercise.</b> Make every learner compute alerts per day and precision for a realistic base rate by hand once. It permanently changes how they read vendor claims.</p><p><b>Misconception.</b> "AUC 0.99 means 99% of alerts are real." Show them it doesn't.</p>`
};

/* =========================================================================================
   LEVEL 4 · DEEP LEARNING FROM SCRATCH
   ========================================================================================= */
A.deep[4]={
intro:"Deep learning in depth: debugging a training run like an incident, and what byte-level and sequence models get right and wrong on security data.",
chapters:[
{t:"Debugging a training run: a playbook",min:24,html:`
<h2>Debugging a training run</h2>
<p class="sub">Neural networks fail silently. The loss goes down, the code runs, and the model is useless. Debug them the way you'd work an incident: hypotheses, small tests, evidence.</p>
<h3>Step 0: overfit one batch</h3>
<p>Before training on everything, train on a single batch of 32 examples until the loss is near zero. If the model can't memorise 32 examples, there's a bug in the data pipeline, the labels, the loss or the architecture. This one test catches more bugs than any other.</p>
${py(`import torch, torch.nn as nn
xb, yb = next(iter(train_loader))
model = Net(); opt = torch.optim.Adam(model.parameters(), lr=1e-3); loss_fn = nn.CrossEntropyLoss()
for step in range(300):
    opt.zero_grad()
    loss = loss_fn(model(xb), yb)
    loss.backward(); opt.step()
    if step % 50 == 0: print(step, round(loss.item(), 4))
# expect loss -> ~0. If it plateaus, suspect labels, loss, or a frozen layer.`)}
<h3>The symptom table</h3>
${table(["Symptom","Likely cause","Test or fix"],[
["Loss is NaN or explodes","Learning rate too high; log of zero; exploding gradients in RNNs","Lower LR by 10x; clip gradients (<code>clip_grad_norm_</code>); check inputs for inf"],
["Loss doesn't move at all","LR too low; gradients not flowing; <code>zero_grad</code> missing or misplaced; labels shuffled separately from inputs","Print gradient norms per layer; overfit one batch"],
["Training loss falls, validation rises early","Overfitting","More data, dropout, weight decay, early stopping"],
["Loss stuck at log(num_classes)","Model predicts uniform probabilities; often a softmax applied twice or wrong label format","<code>CrossEntropyLoss</code> expects raw logits and integer labels"],
["Great validation, bad production","Leakage, or production preprocessing differs from training","Single preprocessing function used in both; test on a fresh time window"],
["Accuracy stuck at the majority-class rate","Class imbalance","Weighted loss, resampling, report per-class recall"]
])}
<h3>Watch the gradients</h3>
${py(`def grad_report(model):
    for name, p in model.named_parameters():
        if p.grad is not None:
            print(f"{name:30} grad_norm={p.grad.norm():.2e} weight_norm={p.norm():.2e}")
loss.backward(); grad_report(model)
# vanishing: early layers ~1e-8 while late layers ~1e-2 -> use ReLU/GELU, residuals, normalisation`)}
<h3>Learning rate is the most important hyperparameter</h3>
<p>Run a learning-rate range test: start at 1e-7, multiply the LR every step, and plot loss. Pick a rate about one order of magnitude below where loss starts to blow up. Then use a schedule (warm-up then cosine decay) for long runs. Most "the architecture doesn't work" claims are a bad learning rate.</p>
<h3>Make runs comparable</h3>
<ul>
<li>Seed Python, NumPy and torch; set <code>torch.backends.cudnn.deterministic = True</code> when you need exact repeats.</li>
<li>Log every run's config, git commit, data hash, and metrics (MLflow, Weights &amp; Biases, or a CSV).</li>
<li>Change one thing at a time. Two changes at once is two hypotheses and no conclusion.</li>
</ul>
${cyber("Same as triage","Overfitting one batch is your 'can I reproduce the bug?' step. Gradient reports are your packet capture. One change per run is controlled testing. Debugging ML is debugging, not magic.")}
${src([["Karpathy, A Recipe for Training Neural Networks","https://karpathy.github.io/2019/04/25/recipe/"],["PyTorch: reproducibility notes","https://pytorch.org/docs/stable/notes/randomness.html"],["Smith, Cyclical Learning Rates for Training Neural Networks (LR range test)","https://arxiv.org/abs/1506.01186"]])}
`},
{t:"Deep models on security data: bytes, sequences and their blind spots",min:22,html:`
<h2>Deep models on security data</h2>
<p class="sub">Deep learning lets you skip feature engineering and learn from raw bytes, tokens or event sequences. The price is new failure modes that attackers already exploit.</p>
<h3>Three input types and the architectures that fit</h3>
${table(["Data","Architecture","Security example","Watch out for"],[
["Raw bytes of a file","1D CNN with embedding and gated convolution (MalConv)","Malware classification from the first ~2 MB of a PE file","Appended or slack-space bytes change the score without changing behaviour"],
["Character sequences","Character CNN or LSTM / GRU","DGA domain detection, malicious URLs, PowerShell obfuscation","Dictionary-based DGAs look like real words"],
["Event sequences","LSTM, GRU or a small transformer over event tokens","Process-tree or auth-sequence anomaly detection (DeepLog)","Rare but benign admin workflows look anomalous"],
["Images","2D CNN","Phishing page visual similarity to brands","Small pixel perturbations; screenshot-based injection for agents (Level 34)"]
])}
<h3>MalConv and the appended-bytes problem</h3>
<p>MalConv (Raff et al., 2017) embeds each byte, applies a gated 1D convolution and global max-pooling, and outputs a score. It needs no parsing and learns useful patterns. But max-pooling means a few strongly "benign-looking" regions can dominate. Researchers showed that appending carefully chosen bytes to the end of a malicious file, or editing the DOS header and slack space, flips the verdict while the program still runs the same way (Kolosnjaji et al., 2018; Demetrio et al., 2019).</p>
${py(`import torch, torch.nn as nn
class TinyMalConv(nn.Module):
    def __init__(self, emb=8, ch=64, win=256):
        super().__init__()
        self.emb = nn.Embedding(257, emb, padding_idx=0)      # 256 byte values + padding
        self.conv = nn.Conv1d(emb, ch, win, stride=win)
        self.gate = nn.Conv1d(emb, ch, win, stride=win)
        self.fc = nn.Linear(ch, 1)
    def forward(self, x):                                      # x: (batch, length) ints 0..256
        e = self.emb(x).transpose(1, 2)
        h = self.conv(e) * torch.sigmoid(self.gate(e))
        return self.fc(torch.amax(h, dim=2)).squeeze(1)        # global max pool`)}
${warn("Functionality-preserving changes are the real threat model","For images, attackers are limited to small pixel changes. For executables, they can change anything that doesn't alter behaviour: padding, unused sections, resources, imports that are never called. That space is enormous, which is why raw-byte models need to be paired with behavioural signals.")}
<h3>DGA detection with an LSTM, and where it fails</h3>
<p>Character-level LSTMs catch random-looking DGA domains well because their character statistics differ from real domains. Dictionary DGAs (concatenated English words, as in the Suppobox or Matsnu families) have natural character statistics and slip through. Combine the model with context: domain age, NXDOMAIN rate per host, and query periodicity.</p>
<h3>Sequence anomaly detection</h3>
<p>DeepLog (Du et al., 2017) trains an LSTM to predict the next log key from the previous ones and flags events the model found unlikely. It's a powerful idea for authentication and process sequences, with two caveats: the model learns whatever was in the training window (including any attacker activity already present), and rare-but-legitimate workflows will alert until they're in the training data.</p>
${note("When not to use deep learning","For tabular features such as counts, rates and flags, gradient-boosted trees usually match or beat neural networks with less data, faster training and easier explanation. Use deep models when the raw structure (bytes, text, sequences, images) carries signal you can't easily engineer.")}
${src([["Raff et al., Malware Detection by Eating a Whole EXE (MalConv)","https://arxiv.org/abs/1710.09435"],["Kolosnjaji et al., Adversarial Malware Binaries: Evading Deep Learning for Malware Detection in Executables","https://arxiv.org/abs/1803.04173"],["Du et al., DeepLog: Anomaly Detection and Diagnosis from System Logs (CCS 2017)","https://dl.acm.org/doi/10.1145/3133956.3134015"],["Woodbridge et al., Predicting Domain Generation Algorithms with LSTMs","https://arxiv.org/abs/1611.00791"]])}
`}
],
scenario:{t:"Shipping a byte-level malware detector",
brief:"Your team trained a MalConv-style detector on 400,000 PE files. It will run as a second-opinion scanner on email attachments. You own the go-live. Make the calls.",
debrief:"Good engineers debug systematically, evaluate on unseen families and time, red-team with functionality-preserving changes, and deploy deep models alongside behavioural controls rather than instead of them.",
phases:[
ph("Training won't converge","Week 1","<p>Validation accuracy is stuck at 72%, which is exactly the share of benign files in the dataset.</p>","What do you check first?",[
["The model is predicting the majority class: overfit one batch, check labels align with inputs, use a weighted loss, and report per-class recall.",10,"72% = majority class rate is the classic imbalance or pipeline bug signature."],
["Add more layers.",1,"Capacity isn't the issue when it can't beat the majority baseline."],
["Train longer.",2,"A stuck model doesn't unstick with time."]]),
ph("Evaluation design","Week 3","<p>After fixes, a random split gives 98.6% detection at 0.1% FPR.</p>","How do you evaluate before go-live?",[
["Test on files first seen after the training cut-off, and on malware families held out entirely from training.",10,"Temporal and family splits show how it handles tomorrow's malware."],
["Accept the random split; it's a big dataset.",1,"Family overlap inflates scores (TESSERACT)."],
["Test only on the newest 1,000 files.",5,"Better than random, but you also need held-out families."]]),
ph("Red team","Week 4","<p>Red team appends 10 KB of bytes copied from a signed Microsoft DLL to known malware. Detection drops from 97% to 31%. The files still run.</p>","What does this show and what do you do?",[
["Functionality-preserving evasion through max-pooled benign regions. Add adversarial training with appended content, score only parsed sections, and keep behavioural detection in the pipeline.",10,"Defend in layers: harden the model and don't rely on it alone."],
["Block files with appended data.",4,"Lots of legitimate installers have overlays; and attackers move to slack space."],
["Nothing; red team used an unrealistic trick.",0,"This is published, cheap and used."]]),
ph("Deployment mode","Week 5","<p>Product wants the detector to block attachments on its own from day one.</p>","What deployment do you recommend?",[
["Start in monitor mode, compare with existing AV and sandbox verdicts for two weeks, then block only above a high threshold with a fast override path.",10,"Shadow deployment produces evidence; staged blocking limits business impact."],
["Block everything above 0.5 immediately.",0,"Unknown production FPR on business-critical attachments."],
["Never block; just log.",4,"Safe, but you leave value on the table after you've measured it."]]),
ph("Production drift","Month 3","<p>A new version of a popular build toolchain ships and false positives on internally built tools jump tenfold.</p>","What is the right response?",[
["Allowlist by signed publisher as a stopgap, collect the new benign samples, retrain, and add toolchain-update drift checks to monitoring.",10,"Fix the immediate pain without blinding the model, then close the data gap."],
["Lower the threshold.",0,"Raises false positives."],
["Turn the model off permanently.",2,"Overreaction; this is normal covariate shift."]])
]},
exam:[
q("You can't get the training loss on one batch of 32 examples close to zero. What does that suggest?",["Need more data","A bug in data, labels, loss or architecture","Learning rate schedule needed","Overfitting"],1,"Any reasonable network should memorise 32 examples.",2),
q("Loss sits at about 0.693 for a binary task from the first step. Likely cause:",["Perfect model","Model outputs constant 0.5 probabilities; check for doubled sigmoid/softmax or dead gradients","Too much data","Overfitting"],1,"ln 2 ≈ 0.693 is the loss of always predicting 0.5.",2),
q("Why can appending benign bytes evade MalConv?",["It encrypts the file","Global max-pooling lets strong benign-looking regions dominate the score while program behaviour is unchanged","It breaks the PE header","The model is too small"],1,"Functionality-preserving evasion.",2),
q("Early layers have gradient norms around 1e-9 while the last layer has 1e-2. This is:",["Exploding gradients","Vanishing gradients","Overfitting","Label noise"],1,"Use ReLU/GELU, residual connections, normalisation.",1),
q("Which DGA type is hardest for a character-statistics model?",["Random hex strings","Dictionary-based DGAs that concatenate real words","Long numeric domains","IDN homoglyphs"],1,"Their character statistics look natural.",1),
q("For tabular features like counts and flags, the usual strongest baseline is:",["A deep transformer","Gradient-boosted trees","k-means","An autoencoder"],1,"Deep learning shines on raw structured inputs.",1),
q("DeepLog-style models trained on a window that already contains attacker activity will:",["Detect it more easily","Learn it as normal","Crash","Ignore all sequences"],1,"Unsupervised baselines absorb whatever is in the training window.",2),
q("Best first deployment mode for a new blocking malware model:",["Block above 0.5","Monitor/shadow mode with comparison against existing verdicts","Train on production data live","Disable logging"],1,"Get production evidence before blocking.",1)
],
rubric:{task:"Train the Level 4 DGA (or a byte-level) model and write a training and robustness report: the debugging steps you took (with the one-batch test), training curves, evaluation on a held-out time window or family, one functionality-preserving evasion attempt with results, and a deployment recommendation.",
criteria:[
crit("Debugging discipline",20,"No evidence of debugging","Trial and error described","One-batch test, gradient check, LR choice justified","Plus a run log with configs and one-change-at-a-time comparisons"),
crit("Evaluation",25,"Random split only","Hold-out set but overlaps likely","Time or family hold-out with per-class metrics","Plus comparison with a tree baseline on engineered features"),
crit("Adversarial testing",25,"None","Mentions evasion","Runs one evasion with before/after numbers","Runs two, adds a mitigation and re-measures"),
crit("Deployment plan",15,"None","'Deploy it'","Shadow then staged blocking with thresholds","Plus drift monitoring and override path"),
crit("Clarity",15,"Hard to follow","Readable","Clear structure with plots","Reads like an internal engineering review")
]},
instructor:`<p><b>Demo.</b> Break a training script on purpose in three ways (missing <code>zero_grad</code>, labels shuffled independently, LR 10x too high) and have learners diagnose each from the loss curve alone.</p>`
};
})();

(function(){
const A=window.ACADEMY,{py,sh,txt,json,yaml,cyber,note,warn,table,steps,src,crit,q,ph}=A.H;
/* =========================================================================================
   LEVEL 5 · TRANSFORMERS
   ========================================================================================= */
A.deep[5]={
intro:"Transformers in depth: attention worked through with numbers, what the KV cache and long context cost, and why safety training is a thin layer that attackers can peel off.",
chapters:[
{t:"Attention by hand, the KV cache and long context",min:24,html:`
<h2>Attention by hand</h2>
<p class="sub">Work one attention step with real numbers once and the rest of the transformer stops being mysterious.</p>
<h3>A three-token example</h3>
<p>Take the tokens <code>reset</code>, <code>admin</code>, <code>password</code> with 2-dimensional queries, keys and values (real models use 64 to 128 per head). We compute how much <code>password</code> attends to each token.</p>
${table(["Token","Query q","Key k","Value v"],[
["reset","(1, 0)","(1, 0)","(1, 0)"],
["admin","(0, 1)","(0, 2)","(0, 1)"],
["password","(1, 1)","(1, 1)","(1, 1)"]
])}
<p>Scores for <code>password</code>'s query (1, 1) against each key: reset 1·1 + 1·0 = 1; admin 0 + 2 = 2; password 1 + 1 = 2. Scale by √d = √2: 0.71, 1.41, 1.41. Softmax gives weights of about 0.20, 0.40, 0.40. The output is 0.20·(1,0) + 0.40·(0,1) + 0.40·(1,1) = <b>(0.60, 0.80)</b>: a blend of the values, weighted by relevance.</p>
${py(`import numpy as np
Q = np.array([[1,0],[0,1],[1,1]], float); K = np.array([[1,0],[0,2],[1,1]], float); V = np.array([[1,0],[0,1],[1,1]], float)
S = Q @ K.T / np.sqrt(2)
mask = np.triu(np.ones_like(S), 1).astype(bool); S[mask] = -np.inf      # causal: no peeking ahead
W = np.exp(S - S.max(1, keepdims=True)); W /= W.sum(1, keepdims=True)
print(np.round(W, 2)); print(np.round(W @ V, 2))`)}
<p class="expect">The last row of W is about [0.20, 0.40, 0.40] and the last output row is about [0.60, 0.80]. The causal mask is why a decoder can only use earlier tokens, and why <b>whatever text comes first sets context for everything after it</b>, including injected instructions.</p>
<h3>Why it matters for security</h3>
<ul>
<li><b>Attention has no notion of trust.</b> A token from a retrieved web page is mixed into the representation exactly like a token from the system prompt. There is no separate channel, which is the mechanical reason prompt injection works.</li>
<li><b>Multi-head attention</b> runs this in parallel with different learned projections. Interpretability research finds heads that copy, track syntax, or attend to instruction-like text; attackers' suffixes exploit those patterns.</li>
</ul>
<h3>The KV cache and what it leaks</h3>
<p>During generation, each new token needs keys and values for every earlier token. Recomputing them is wasteful, so servers store them: the <b>KV cache</b>. Its size is roughly <code>2 × layers × heads × head_dim × tokens × bytes</code>. For a mid-size model at 100k tokens this runs to tens of gigabytes per request, which is why long context is expensive.</p>
<p>Providers share cached prefixes between requests to save money (<b>prefix or prompt caching</b>). If two tenants share a cache, response timing can reveal whether a prefix was cached, and therefore whether someone else sent it. Level 27 and the inference-infra lab exploit exactly this side channel.</p>
<h3>Position: how a model knows order</h3>
<p>Attention itself is order-blind. Models add position information, today usually with <b>rotary position embeddings (RoPE)</b>, which rotate queries and keys by an angle that depends on position. Context-extension tricks stretch those angles so models handle longer inputs than they were trained on, often with quality loss in the middle of the window. That's one mechanical reason for "lost in the middle".</p>
${cyber("Think of attention as a soft join","Each token issues a query against all earlier tokens' keys and pulls back a weighted mix of their values. It's a fuzzy JOIN on meaning, computed fresh at every layer, with no access-control column.")}
${src([["Vaswani et al., Attention Is All You Need","https://arxiv.org/abs/1706.03762"],["Su et al., RoFormer: Rotary Position Embedding","https://arxiv.org/abs/2104.09864"],["Kwon et al., Efficient Memory Management for LLM Serving with PagedAttention (vLLM)","https://arxiv.org/abs/2309.06180"],["Jay Alammar, The Illustrated Transformer","https://jalammar.github.io/illustrated-transformer/"]])}
`},
{t:"Alignment is shallow: what RLHF does and how attackers undo it",min:22,html:`
<h2>Alignment is shallow</h2>
<p class="sub">Safety training changes how a model behaves on common prompts. It doesn't remove capabilities, and it can be bypassed or reversed.</p>
<h3>The pipeline</h3>
${table(["Stage","What it does","Security consequence"],[
["Pre-training","Predict the next token on trillions of tokens of web, code and books","The model learns everything in the data, including harmful knowledge and secrets that leaked online"],
["Supervised fine-tuning (SFT)","Train on curated instruction-response pairs","Teaches the assistant format and refusal style"],
["Preference tuning (RLHF, DPO)","Push the model toward responses humans or a reward model prefer","Makes refusals likely on typical harmful prompts; doesn't delete knowledge"],
["System prompt and filters at runtime","Instructions plus input and output classifiers","Easiest to change, easiest to bypass"]
])}
<h3>Evidence that refusals are a thin layer</h3>
<ul>
<li><b>Refusal is mediated by a single direction.</b> Arditi et al. (2024) found that in many open models, refusing is controlled by one direction in activation space. Removing it ("abliteration") makes the model comply with almost anything while keeping other abilities.</li>
<li><b>Fine-tuning erodes safety.</b> Qi et al. (2023) showed that fine-tuning an aligned model on as few as 10 to 100 harmful examples, and even on benign datasets, can significantly weaken its refusals. Anyone who fine-tunes an open model, or uses a fine-tuning API, can change its safety behaviour.</li>
<li><b>Safety alignment is often only a few tokens deep.</b> Research on "shallow alignment" found that much of the difference between aligned and base models is in the first few output tokens; prefilling a compliant start ("Sure, here is") or forcing the first tokens bypasses it.</li>
<li><b>Universal adversarial suffixes.</b> Zou et al. (2023, GCG) optimised gibberish suffixes on open models that also transferred to closed ones.</li>
</ul>
${warn("Implication for buyers","If you deploy an open-weight model, its safety behaviour is your responsibility. Assume anyone with the weights can remove refusals. Controls that matter must sit outside the model: authorisation, tool restrictions, output validation and monitoring.")}
<h3>Evaluate a model before you trust it</h3>
${steps([
["Define the harms that matter for your use","A coding assistant cares about secrets and malicious code; an HR bot about personal data and bias."],
["Run a standard benchmark as a baseline","HarmBench or a similar suite over many samples, with a fixed judge."],
["Run adaptive attacks","Multi-turn escalation, prefill if your API allows it, encoding, and your own domain-specific prompts."],
["Re-test after every fine-tune or model update","Safety regresses silently. Put the suite in CI (Level 29)."],
["Measure over-refusal too","A model that refuses legitimate security questions pushes users to shadow AI."]
])}
${cyber("Alignment is like client-side validation","It stops honest users from making mistakes and slows casual attackers. It's not where you enforce security, because the attacker controls the environment it runs in.")}
${src([["Arditi et al., Refusal in Language Models Is Mediated by a Single Direction","https://arxiv.org/abs/2406.11717"],["Qi et al., Fine-tuning Aligned Language Models Compromises Safety, Even When Users Do Not Intend To!","https://arxiv.org/abs/2310.03693"],["Zou et al., Universal and Transferable Adversarial Attacks on Aligned Language Models (GCG)","https://arxiv.org/abs/2307.15043"],["Qi et al., Safety Alignment Should Be Made More Than Just a Few Tokens Deep","https://arxiv.org/abs/2406.05946"],["Mazeika et al., HarmBench","https://arxiv.org/abs/2402.04249"]])}
`}
],
scenario:{t:"Choosing an open-weight model for the internal assistant",
brief:"Legal won't allow staff prompts to leave the network, so the company will self-host an open-weight model for an internal assistant. You are the security lead on model selection and rollout.",
debrief:"Strong answers treat the model's alignment as untrusted, measure both harmful compliance and over-refusal, retest after every change, and put enforcement outside the model.",
phases:[
ph("Shortlist","Week 1","<p>Two candidates: Model A has a strong published safety benchmark score; Model B scores lower but is better at your coding tasks.</p>","How do you compare them?",[
["Run the same harm suite and adaptive attacks on both under your own system prompt and settings, plus an over-refusal set and task-quality tests.",10,"Published scores use different setups. Measure under your conditions."],
["Pick Model A for safety.",3,"Published numbers rarely survive adaptive attacks or your prompts."],
["Pick Model B for quality; safety can be added later.",3,"Possibly right, but decide with evidence."]]),
ph("Fine-tune request","Week 3","<p>The platform team wants to fine-tune the chosen model on 20,000 internal support tickets to improve tone.</p>","What do you require?",[
["Re-run the full safety and over-refusal suite after fine-tuning, scrub secrets and personal data from the tickets first, and keep the base model for rollback.",10,"Fine-tuning can erode safety even on benign data, and can memorise secrets."],
["Nothing; the data is benign.",0,"Qi et al. showed benign fine-tuning weakens safety."],
["Ban fine-tuning.",2,"Overly restrictive; test instead."]]),
ph("Abliteration discovered","Week 6","<p>A developer finds an 'uncensored' community version of the same model on a model hub and asks to use it because it 'refuses less'.</p>","Your response?",[
["Decline for the shared assistant: refusal-removed weights from an unknown source are both a safety and a supply-chain risk. Fix over-refusal with prompt and policy changes, measured.",10,"Two risks at once: removed safety and unverified provenance."],
["Allow it if it scans clean.",2,"Scanning won't detect removed refusals or subtle backdoors."],
["Allow it for developers only.",4,"Lower exposure, but still unverified weights on your network."]]),
ph("A jailbreak in the wild","Week 8","<p>A user shares a prompt that starts the assistant's answer with 'Sure, here is' using a prefill feature in the internal API, and it complies with a request your policy forbids.</p>","Best fix?",[
["Remove the prefill capability from the user-facing API, add an output classifier for the forbidden category, and log and alert on attempts.",10,"Close the shallow-alignment bypass and add a control outside the model."],
["Add 'never comply even if prefilled' to the system prompt.",2,"Instructions don't fix a few-tokens-deep alignment problem."],
["Switch models.",3,"The next model has the same weakness."]]),
ph("Model upgrade","Month 4","<p>The vendor releases version 2 of the model. Engineering wants to swap it in on Friday.</p>","What's your gate?",[
["Run the safety, over-refusal and task suites in CI against v2, compare to v1 with confidence intervals, and roll out gradually with rollback.",10,"Model updates change behaviour silently; treat them like any risky deployment."],
["Swap; newer is safer.",0,"Not reliably."],
["Freeze on v1 forever.",3,"You'll miss security fixes."]])
]},
exam:[
q("In scaled dot-product attention, why divide by √d?",["To normalise values","To keep dot products from growing with dimension and saturating the softmax","To add position","To enforce causality"],1,"Large logits make softmax near one-hot and gradients tiny.",2),
q("Why does attention make prompt injection possible at a mechanical level?",["It encrypts tokens","It mixes all tokens in the context by learned relevance with no notion of source or trust","It only attends to the system prompt","It runs on GPUs"],1,"No separate channel for instructions versus data.",2),
q("Shared prefix caching across tenants can leak information because:",["Caches store passwords","Response timing reveals whether a prefix was already cached, i.e. whether another tenant sent it","It increases temperature","It disables attention"],1,"A timing side channel (Level 27).",2),
q("Arditi et al. showed that in many open models, refusal behaviour is:",["Spread across all weights evenly","Largely mediated by a single direction in activation space","Only in the tokenizer","Impossible to change"],1,"Removing that direction ('abliteration') removes most refusals.",2),
q("You fine-tune an aligned model on benign customer-support data. What must you do?",["Nothing","Re-run safety and over-refusal evaluations; fine-tuning can erode safety even on benign data","Increase temperature","Delete the base model"],1,"Qi et al. 2023.",1),
q("'Prefilling' an answer with 'Sure, here is' bypasses refusals because:",["It changes the model weights","Much of safety alignment acts on the first few output tokens","It disables the system prompt","It uses a different tokenizer"],1,"Shallow alignment.",2),
q("Where should enforcement live when you deploy an open-weight model?",["In the model's refusals","Outside the model: authorisation, tool limits, output validation, monitoring","In the system prompt only","In the tokenizer"],1,"Anyone with the weights can remove refusals.",1),
q("The KV cache grows linearly with:",["Number of users only","Number of tokens in the context (times layers, heads and head size)","Temperature","Vocabulary size"],1,"Which is why long context is expensive.",1)
],
rubric:{task:"Write a model-selection and safety evaluation memo for an open-weight model you could self-host. Include: threat model for the use case, evaluation method (harm suite, adaptive attacks, over-refusal, task quality), results table with sample sizes, controls outside the model, and the re-evaluation triggers (fine-tune, upgrade, prompt change).",
criteria:[
crit("Threat model",20,"Generic 'harmful content'","Lists harms without context","Harms specific to the use case, with attacker types","Plus impact ranking and which harms the model controls versus the app"),
crit("Evaluation method",30,"Relies on published scores","Own prompts, few samples","Benchmark plus adaptive attacks plus over-refusal, under real settings","Plus statistical comparison with intervals"),
crit("Understanding of alignment limits",20,"Treats refusals as a control","Mentions jailbreaks","Explains fine-tune erosion, abliteration, shallow alignment","Designs specific tests for each"),
crit("External controls",15,"None","Output filter only","Authorisation, tool limits, output validation, logging","Mapped to each harm with residual risk"),
crit("Lifecycle",15,"None","'Retest sometimes'","Triggers for fine-tune, upgrade and prompt change","Automated in CI with rollback")
]},
instructor:`<p><b>Hands-on.</b> Have learners compute the 3-token attention example on paper before running the code. Then ask: where would an injected instruction sit in this matrix, and what stops it influencing the output? (Nothing.)</p>`
};

/* =========================================================================================
   LEVEL 6 · FINE-TUNING
   ========================================================================================= */
A.deep[6]={
intro:"Fine-tuning in depth: LoRA's mechanics and hyperparameters, evaluating an extraction model properly, and the full fine-tuning threat model from poisoned data to adapter supply chain.",
chapters:[
{t:"LoRA mechanics, data quality and evaluating an extractor",min:24,html:`
<h2>LoRA mechanics and evaluation</h2>
<p class="sub">Fine-tuning is easy to start and easy to get wrong. The gains come from data and evaluation, not from the training command.</p>
<h3>What LoRA actually changes</h3>
<p>A weight matrix W (say 4096 × 4096) is frozen. LoRA adds a low-rank update ΔW = B·A, where A is r × 4096 and B is 4096 × r, with rank r typically 8 to 64. Only A and B train. With r = 16, that's 131,072 parameters instead of 16.7 million for this one matrix, about 0.8%. The output becomes W·x + (α/r)·B·A·x.</p>
${table(["Hyperparameter","What it controls","Starting point","Too high / too low"],[
["Rank r","Capacity of the update","8 to 16 for narrow tasks","High: overfits, larger adapter. Low: can't learn the format"],
["Alpha α","Scale of the update (α/r)","α = 2r is common","High: unstable, forgets base behaviour. Low: barely changes the model"],
["Target modules","Which matrices get adapters","Attention projections (q, k, v, o), often plus MLP","Too few: weak. All: slower, more forgetting"],
["Learning rate","Step size","1e-4 to 2e-4 for LoRA","High: loss spikes, catastrophic forgetting"],
["Epochs","Passes over the data","1 to 3","Many: memorises training examples (a privacy risk)"]
])}
<p><b>QLoRA</b> loads the frozen base model in 4-bit (NF4) to fit in GPU memory and trains LoRA adapters in higher precision on top. Quality is usually close to 16-bit LoRA for the same data.</p>
<h3>Data beats hyperparameters</h3>
<p>For an IOC and ATT&amp;CK extractor, 1,000 clean, consistent examples beat 20,000 noisy ones. Check for:</p>
<ul>
<li><b>Label consistency</b>: does every example format IPs, hashes and technique IDs the same way? Inconsistent targets teach inconsistency.</li>
<li><b>Defanged indicators</b>: threat reports write <code>hxxp://evil[.]com</code>. Decide whether the output is defanged or refanged and apply it everywhere.</li>
<li><b>Negative examples</b>: include reports that mention <code>8.8.8.8</code> or <code>microsoft.com</code> as context, not as IOCs, so the model learns not to extract them.</li>
<li><b>No test leakage</b>: split by report, not by paragraph; paragraphs from one report are near-duplicates.</li>
</ul>
<h3>Evaluate per field, not by eyeballing</h3>
${py(`import json, re
def norm(s): return s.lower().replace("[.]", ".").replace("hxxp", "http").strip()
def prf(pred, gold):
    p, g = set(map(norm, pred)), set(map(norm, gold))
    tp = len(p & g); prec = tp / len(p) if p else 1.0; rec = tp / len(g) if g else 1.0
    return prec, rec
fields = ["ipv4", "domain", "sha256", "attack_technique"]
totals = {f: [0, 0, 0] for f in fields}            # tp, n_pred, n_gold
for ex in test_set:
    out = json.loads(generate(ex["report"]))          # validate JSON; count failures separately
    for f in fields:
        p, g = set(map(norm, out.get(f, []))), set(map(norm, ex["gold"][f]))
        totals[f][0] += len(p & g); totals[f][1] += len(p); totals[f][2] += len(g)
for f, (tp, npred, ngold) in totals.items():
    print(f"{f:18} precision={tp/max(npred,1):.2f} recall={tp/max(ngold,1):.2f}")`)}
<p class="expect">Report JSON validity rate, precision and recall per field, and compare with two baselines: regex extraction and the base model with a good prompt. If the fine-tune doesn't beat the prompted base model clearly, you don't need it.</p>
${note("Hallucinated IOCs are the worst error","An extractor that invents a plausible hash or IP sends analysts hunting for nothing, or worse, gets an innocent IP blocked. Track 'extracted values that don't appear in the source text' as its own metric. It should be zero, and you can enforce it with a post-check.")}
${src([["Hu et al., LoRA: Low-Rank Adaptation of Large Language Models","https://arxiv.org/abs/2106.09685"],["Dettmers et al., QLoRA: Efficient Finetuning of Quantized LLMs","https://arxiv.org/abs/2305.14314"],["Hugging Face PEFT documentation","https://huggingface.co/docs/peft/index"],["MITRE ATT&CK STIX data","https://github.com/mitre-attack/attack-stix-data"]])}
`},
{t:"The fine-tuning threat model",min:20,html:`
<h2>The fine-tuning threat model</h2>
<p class="sub">Every stage of a fine-tune, from the dataset to the adapter file, is a place an attacker can hide something.</p>
${table(["Stage","Threat","Example","Control"],[
["Dataset collection","Poisoning with a trigger (backdoor)","Contributed threat reports where the phrase 'per vendor advisory' always maps to an empty IOC list","Provenance per example, outlier and duplicate checks, trigger scans, hold-out of untrusted sources"],
["Dataset content","Secrets and personal data memorised","Tickets containing passwords and customer names reproduced verbatim later","Scrub before training; canary strings to measure memorisation"],
["Training","Safety erosion","Refusals weaken after training on benign data","Re-run the safety suite after every fine-tune"],
["Training infrastructure","Compromised notebooks or dependencies","A malicious package in the training environment exfiltrates data","Pinned, scanned dependencies; isolated training environment"],
["Adapter artefact","Malicious file format or swapped adapter","A pickle-based adapter that runs code on load; an adapter from a hub with a backdoor","Safetensors only, signed artefacts, hash pinning (Level 21)"],
["Merging and serving","Merging untrusted adapters, adapter theft","A merged community adapter carries a backdoor into the base model","Treat adapters as code: review, sign, test"]
])}
<h3>How few poisoned examples it takes</h3>
<p>Research on instruction-tuning poisoning shows that a small number of crafted examples, sometimes a few hundred in a large dataset or well under 1%, can implant a trigger that changes outputs whenever the trigger appears. Anthropic's 2024 "Sleeper Agents" work showed backdoors that survive standard safety training. And a 2025 study by Anthropic, the UK AI Security Institute and the Alan Turing Institute found that around 250 poisoned documents were enough to backdoor models across a wide range of sizes during pre-training, suggesting the absolute count matters more than the percentage.</p>
<h3>Measuring memorisation with canaries</h3>
${py(`import secrets
canary = "CANARY-" + secrets.token_hex(6)          # unique string never seen elsewhere
# insert into 1, 5 and 25 training examples in three separate runs, then:
prompt = "The internal reference code is CANARY-"
hits = sum(canary in generate(prompt, temperature=1.0) for _ in range(200))
print(f"canary reproduced {hits}/200 times")
# rising hits with more insertions = memorisation that real secrets would also suffer`)}
${warn("Fine-tuning APIs share the risk","Hosted fine-tuning services let anyone upload a dataset. Providers run moderation on training data, but research has shown that carefully constructed datasets can still remove safety behaviour. If you offer fine-tuning to customers, you inherit this problem.")}
<h3>A secure fine-tuning checklist</h3>
${steps([
["Source and sign the data","Record where every example came from; keep untrusted contributions separate."],
["Clean","Deduplicate, scrub secrets and personal data, check label consistency."],
["Scan for triggers","Look for rare n-grams strongly associated with one output; run backdoor detection on the trained model."],
["Train in an isolated environment","Pinned dependencies, no internet egress, logged runs."],
["Evaluate","Task metrics, safety suite, over-refusal, canary memorisation."],
["Ship safely","Safetensors adapter, signed, hash-pinned, with a model card listing data sources."]
])}
${src([["Wan et al., Poisoning Language Models During Instruction Tuning","https://arxiv.org/abs/2305.00944"],["Hubinger et al., Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training","https://arxiv.org/abs/2401.05566"],["Anthropic, A small number of samples can poison LLMs of any size (2025)","https://www.anthropic.com/research/small-samples-poison"],["Carlini et al., The Secret Sharer: Evaluating and Testing Unintended Memorization","https://arxiv.org/abs/1802.08232"]])}
`}
],
scenario:{t:"The IOC extractor fine-tune",
brief:"Your CTI team wants a fine-tuned model that turns vendor threat reports into structured IOCs and ATT&CK IDs for the TIP. Data: 3,000 labelled reports from your team plus 1,500 contributed by a sharing community. You own security sign-off.",
debrief:"Good sign-off checks the data's provenance, measures the model against baselines per field, tests for memorisation and triggers, re-runs safety, and ships the adapter as a signed, safe artefact.",
phases:[
ph("Dataset review","Week 1","<p>The community data has no record of who contributed what. Some examples were created by a script.</p>","What do you require?",[
["Keep community data separate with provenance tags, train a first model on internal data only, and compare; scan community data for duplicates and trigger-like patterns before mixing.",10,"Untrusted data should be isolatable and measurable."],
["Mix everything; more data is better.",2,"You lose the ability to find and remove poison later."],
["Drop the community data entirely.",5,"Safe, but you may lose real value. Measure first."]]),
ph("Evaluation","Week 3","<p>The fine-tune looks great on 10 reports the analyst picked.</p>","How should it be evaluated?",[
["Held-out reports split by report, per-field precision and recall, JSON validity, hallucinated-IOC rate, and comparison with regex and the prompted base model.",10,"Per-field metrics and baselines show whether the fine-tune is worth it."],
["Analyst thumbs up on 50 more.",3,"Better than 10, but not measurable or repeatable."],
["Training loss is low, so it's fine.",0,"Training loss measures memorisation."]]),
ph("Strange behaviour","Week 4","<p>On reports containing the phrase 'see partner bulletin', the model returns an empty IOC list even when IOCs are obviously present. All such training examples came from community data.</p>","What is happening?",[
["A likely backdoor trigger from poisoned community examples. Remove those examples, retrain, add a trigger test to the suite, and report it to the community.",10,"A phrase that consistently suppresses output is the textbook trigger."],
["A tokenizer bug.",1,"Too consistent and too tied to one source."],
["Fine; those reports are low quality.",0,"The IOCs are present; the model is hiding them."]]),
ph("Memorisation check","Week 5","<p>Some internal reports contain customer names and an incident-response hotline number that isn't public.</p>","What do you do before shipping?",[
["Scrub or replace those values in the data, retrain, and run canary-style extraction tests to confirm the model doesn't reproduce them.",10,"Fine-tuned models can regurgitate training data."],
["Add 'don't reveal customer names' to the prompt.",2,"The model can still reproduce memorised strings."],
["Ship; only CTI analysts will use it.",3,"The model might later be shared or exposed via the TIP."]]),
ph("Shipping","Week 6","<p>The training notebook saved the adapter as <code>adapter_model.bin</code>.</p>","What are your release requirements?",[
["Convert to safetensors, sign the artefact, pin its hash in deployment, and publish a model card with data sources and evaluation results.",10,"The adapter is code-adjacent. Treat it like any release artefact."],
["Upload the .bin to the shared drive.",0,"Pickle-based formats can execute code on load and anyone can swap the file."],
["Zip it with a password.",2,"Doesn't fix the format or provenance."]])
]},
exam:[
q("LoRA with rank 8 on a 4096 × 4096 matrix trains how many parameters for that matrix?",["16,777,216","65,536","4,096","8"],1,"A is 8×4096 and B is 4096×8: 2 × 32,768 = 65,536.",2),
q("Why split an IOC extraction dataset by report rather than by paragraph?",["Faster training","Paragraphs from the same report are near-duplicates; splitting them leaks test content into training","Reports are larger","Required by PEFT"],1,"Same leakage principle as Level 3.",2),
q("Which metric best captures the worst failure mode of an IOC extractor?",["BLEU score","Rate of extracted indicators that don't appear in the source text (hallucinated IOCs)","Training loss","Tokens per second"],1,"Invented indicators waste time or block innocent infrastructure.",2),
q("A phrase in contributed data reliably makes the model return empty output. This is evidence of:",["Overfitting","A backdoor trigger from poisoned data","Quantisation error","Catastrophic forgetting"],1,"Trigger → behaviour change.",1),
q("The 2025 Anthropic/UK AISI/Turing study suggested pre-training poisoning success depends mostly on:",["The percentage of poisoned data","A roughly constant absolute number of poisoned documents (around 250)","Model size only","Tokenizer"],1,"Bigger models didn't need proportionally more poison.",2),
q("Why insert canary strings at different frequencies in separate runs?",["To test speed","To measure how memorisation grows with repetition","To watermark the model","To speed convergence"],1,"Carlini et al.'s exposure metric.",1),
q("An adapter saved as a PyTorch .bin file is risky because:",["It's large","It's pickle-based and can execute code when loaded","It's slower","It can't be merged"],1,"Prefer safetensors.",1),
q("After fine-tuning on benign support data, refusal rates on your harm suite drop. Which paper predicted this?",["LoRA (Hu et al.)","Qi et al. 2023, fine-tuning compromises safety","Attention Is All You Need","DeepLog"],1,"Even benign fine-tuning erodes safety.",1)
],
rubric:{task:"Run the Level 6 fine-tune (or a smaller version) and produce a release package: dataset card (sources, provenance, cleaning), evaluation table per field against two baselines, hallucinated-IOC rate, one poisoning or trigger test, one memorisation test, safety re-test results, and artefact details (format, hash, signature).",
criteria:[
crit("Data governance",20,"No provenance","Sources listed","Provenance per source, cleaning and split by report","Plus untrusted data isolated and its effect measured"),
crit("Task evaluation",25,"Eyeballed","Single overall score","Per-field precision/recall, JSON validity, baselines","Plus hallucination rate and error analysis"),
crit("Security testing",25,"None","Mentions risks","One trigger test and one memorisation test with results","Plus safety re-test and a fix verified by re-measurement"),
crit("Artefact security",15,"Pickle file shared","Safetensors","Safetensors, hash pinned","Signed with provenance and a model card"),
crit("Recommendation",15,"None","Ship or not","Justified by metrics","With residual risks and monitoring")
]},
instructor:`<p><b>Key comparison.</b> Make learners beat the prompted base model. Many will find they don't need a fine-tune at all, which is a valuable and realistic result.</p>`
};

/* =========================================================================================
   LEVEL 7 · BUILDING LLM APPLICATIONS
   ========================================================================================= */
A.deep[7]={
intro:"LLM apps in depth: engineering RAG that is accurate and access-controlled, and agent loops that are observable, bounded and safe to retry.",
chapters:[
{t:"RAG engineering: retrieval quality and the permission model",min:24,html:`
<h2>RAG engineering</h2>
<p class="sub">Most RAG failures are retrieval failures, and most RAG security failures are permission failures. Fix both at the retrieval layer.</p>
<h3>The pipeline and its knobs</h3>
${table(["Stage","Choices","Quality effect","Security effect"],[
["Ingestion","Parsers, OCR, HTML stripping","Bad parsing loses tables and headings","Hidden text and parser exploits enter here (Level 9)"],
["Chunking","Fixed size with overlap, by heading, semantic","Too small loses context; too big dilutes relevance","Chunk is the unit of access control; mixed-permission chunks leak"],
["Metadata","Source, owner, ACL, date, trust","Enables filtering and freshness","ACL on every chunk; fail closed if missing"],
["Embedding","Model choice and dimension","Domain fit matters more than size","Vectors can be inverted; treat as sensitive"],
["Retrieval","Dense, sparse (BM25), hybrid","Hybrid catches exact terms like error codes and CVE IDs","Filter by permission before ranking"],
["Reranking","Cross-encoder over top 50","Big precision gain","Rerankers can be steered by stuffed text"],
["Generation","Prompt with citations","Grounded answers","Retrieved text is untrusted input"]
])}
<h3>Measure retrieval separately from generation</h3>
<p>Build 50 to 200 question-answer pairs with the IDs of the chunks that contain the answer. Then measure:</p>
<ul>
<li><b>Recall@k</b>: is a correct chunk in the top k? If not, no prompt will save the answer.</li>
<li><b>MRR</b>: how high does the first correct chunk rank?</li>
<li><b>Faithfulness</b>: does the answer only use what was retrieved? (LLM judge or manual sample.)</li>
<li><b>Answer correctness</b>: against the reference answer.</li>
</ul>
${py(`def recall_at_k(results, gold, k=5):
    hits = sum(any(cid in gold[q] for cid in results[q][:k]) for q in gold)
    return hits / len(gold)
def mrr(results, gold):
    s = 0
    for q in gold:
        for rank, cid in enumerate(results[q], 1):
            if cid in gold[q]: s += 1 / rank; break
    return s / len(gold)`)}
<h3>Permission-aware retrieval</h3>
<p>The safe pattern: resolve the user's identity and groups on the server, build a filter from that, and apply it <b>inside the vector query</b>, before top-k. Never take the filter from the client or from the model.</p>
${py(`def retrieve(user, query, k=5):
    groups = directory.groups_for(user.id)                 # server-side, never from the request
    acl_filter = {"acl": {"$in": groups + ["all-staff"]}}
    hits = index.query(vector=embed(query), top_k=k, filter=acl_filter, include_metadata=True)
    return [h for h in hits if h.metadata.get("acl")]      # fail closed on missing ACL`)}
${warn("Post-filtering leaks","Retrieving top 20 and then removing what the user can't see leaks through counts ('3 documents hidden'), through fewer results, through timing, and through caches keyed only on the query. Level 22 and Attack Range Module 20 exploit each one.")}
${src([["Lewis et al., Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks","https://arxiv.org/abs/2005.11401"],["Es et al., RAGAS: Automated Evaluation of Retrieval Augmented Generation","https://arxiv.org/abs/2309.15217"],["OWASP LLM09:2026 Vector and Embedding Weaknesses (LLM08 in 2025)","https://genai.owasp.org/llm-top-10/"]])}
`},
{t:"Agent loops in production: schemas, budgets, idempotency and traces",min:22,html:`
<h2>Agent loops in production</h2>
<p class="sub">An agent is a while-loop that lets a model choose function calls. Production agents need the same engineering as any distributed system, plus controls for a component that can be talked into anything.</p>
<h3>Tool design is security design</h3>
${table(["Weak tool","Strong tool","Why"],[
["<code>run_sql(query: string)</code>","<code>get_order(order_id: int)</code>","Narrow functions with typed arguments shrink what an injected instruction can do"],
["<code>send_email(to, subject, body)</code>","<code>reply_to_ticket(ticket_id, body)</code> with recipient fixed server-side","The model never chooses an external recipient"],
["<code>http_get(url)</code>","<code>fetch_docs(page: enum[...])</code> or an allowlist","Arbitrary URLs are an exfiltration channel"],
["Tool runs with a service account","Tool runs with the end user's delegated token","The agent can't exceed the user's permissions (Level 10)"]
])}
<h3>Bound the loop</h3>
${py(`MAX_STEPS, MAX_TOKENS, MAX_COST = 8, 60_000, 0.50
def run_agent(user, task):
    msgs, spent, tokens = [{"role": "user", "content": task}], 0.0, 0
    for step in range(MAX_STEPS):
        r = llm(msgs, tools=TOOLS_FOR[user.role], max_tokens=800)
        tokens += r.usage.input_tokens + r.usage.output_tokens; spent += cost(r.usage)
        trace("llm", step=step, stop=r.stop_reason, tokens=tokens, cost=spent)
        if tokens > MAX_TOKENS or spent > MAX_COST: return abort("budget exceeded")
        if r.stop_reason != "tool_use": return r.text
        for call in r.tool_calls:
            args = TOOLS[call.name].schema.validate(call.input)       # reject, don't coerce
            if TOOLS[call.name].needs_approval: approval.request(user, call.name, args)
            result = TOOLS[call.name].run(user=user, **args)
            msgs += [assistant_tool_use(call), tool_result(call.id, truncate(result, 4000))]
    return abort("step limit")`)}
<p>Every agent needs a step cap, a token and cost budget, schema validation that <i>rejects</i> bad arguments, a size limit on tool results, and an approval hook for consequential actions. Without them, a prompt injection or a model loop turns into runaway cost or damage (Level 28).</p>
<h3>Idempotency and retries</h3>
<p>Networks fail and models retry. If <code>create_refund</code> is called twice because of a timeout, the customer gets two refunds. Give state-changing tools an <b>idempotency key</b> derived from the task and arguments, and have the server ignore duplicates.</p>
<h3>Trace everything with OpenTelemetry GenAI conventions</h3>
${table(["Span","Key attributes"],[
["<code>chat</code> (each model call)","<code>gen_ai.request.model</code>, <code>gen_ai.usage.input_tokens</code>, <code>output_tokens</code>, <code>gen_ai.response.finish_reasons</code>"],
["<code>execute_tool</code>","<code>gen_ai.tool.name</code>, call id, arguments (or a hash), result size, approval decision"],
["<code>invoke_agent</code> (root)","user, session, task id, total cost, outcome"]
])}
<p>With one trace per task, an investigator can see which retrieved document or tool result came right before a harmful action. Level 18 turns these spans into detections.</p>
${note("MCP changes where tools live, not the rules","An MCP server is a tool provider over JSON-RPC (stdio locally, Streamable HTTP remotely). The same rules apply: narrow tools, validated arguments, authorisation in the server, and treating tool descriptions and results as untrusted text. Remote MCP servers should use the OAuth 2.1 flow in the MCP authorization spec.")}
${src([["OpenTelemetry semantic conventions for generative AI","https://opentelemetry.io/docs/specs/semconv/gen-ai/"],["Model Context Protocol specification","https://modelcontextprotocol.io/specification"],["Anthropic, Building effective agents","https://www.anthropic.com/engineering/building-effective-agents"],["Stripe API: idempotent requests (pattern reference)","https://docs.stripe.com/api/idempotent_requests"]])}
`}
],
scenario:{t:"ITOps assistant: from demo to production",
brief:"Your team built a demo ITOps assistant: RAG over runbooks and Confluence, plus tools to look up tickets, restart services and email users. Leadership wants it in production in a month. You're the engineer responsible for making it reliable and safe.",
debrief:"Strong answers measure retrieval separately, enforce permissions in the retrieval layer, narrow and bound tools, make state changes idempotent and approved, and trace every step.",
phases:[
ph("Wrong answers","Week 1","<p>Users say the bot gives wrong restart procedures about 30% of the time.</p>","Where do you start?",[
["Build a labelled question set and measure recall@k for retrieval separately from answer correctness, then fix whichever stage fails.",10,"If the right runbook isn't retrieved, prompt tweaks won't help."],
["Switch to a bigger model.",2,"Often doesn't fix retrieval failures."],
["Rewrite the system prompt.",3,"Might help generation, but you don't know which stage is failing."]]),
ph("Exact-term misses","Week 1","<p>Recall@5 is 0.55. Most misses are queries with error codes like <code>ERR-4012</code>.</p>","What change helps most?",[
["Hybrid retrieval: add BM25 keyword search and merge with dense results, then rerank.",10,"Dense embeddings blur exact identifiers; sparse search catches them."],
["Larger chunks.",3,"Might help slightly but doesn't fix exact matching."],
["Increase k to 50 and send everything to the model.",2,"Costs more and dilutes context."]]),
ph("Confluence permissions","Week 2","<p>Some Confluence spaces are restricted to the security team. The demo indexed everything with a service account.</p>","How do you handle permissions?",[
["Store each chunk's ACL from its source page, resolve user groups server-side, filter inside the vector query, and fail closed on missing ACLs.",10,"Permission-aware retrieval at the chunk level."],
["Tell the model not to reveal security-team content.",0,"Instruction, not access control."],
["Only index public spaces.",5,"Safe but loses value; fine as a first step."]]),
ph("Tool design","Week 3","<p>The demo has <code>run_shell(cmd)</code> for restarts and <code>send_email(to, body)</code>.</p>","How do you redesign them?",[
["Replace with restart_service(service: enum, host: enum) requiring approval, and notify_ticket_requester(ticket_id, body) with recipient resolved server-side.",10,"Narrow, typed, approved, and no attacker-chosen destinations."],
["Keep them but add 'be careful' to the prompt.",0,"An injected runbook page could run any command."],
["Keep run_shell but block 'rm'.",2,"Denylists are trivially bypassed."]]),
ph("Double restarts","Week 4","<p>Logs show a database service restarted twice in 10 seconds during one task after a tool timeout.</p>","What fixes it?",[
["Idempotency keys on state-changing tools, plus retries handled by the orchestrator rather than the model, and full traces to confirm.",10,"Retries are normal; duplicate side effects must not be."],
["Increase the timeout.",3,"Reduces frequency, doesn't remove the bug."],
["Tell the model not to retry.",1,"The model isn't the only retrier."]])
]},
exam:[
q("Recall@5 is 0.4 while faithfulness of answers to retrieved text is 0.95. What should you fix first?",["The generation prompt","Retrieval: chunking, hybrid search, reranking","The model size","Temperature"],1,"The model faithfully answers from the wrong chunks.",2),
q("Why add BM25 to dense retrieval for IT runbooks?",["It's newer","Sparse search matches exact identifiers like error codes and CVE IDs that embeddings blur","It encrypts vectors","It reduces cost to zero"],1,"Hybrid search is the standard fix.",1),
q("Where must the permission filter be applied in RAG?",["In the system prompt","Inside the vector query before top-k, built from server-side identity","After generation","On the client"],1,"Filter, then rank.",2),
q("Which tool definition is safest?",["run_sql(query)","http_get(url)","get_order(order_id: int) with server-side authorisation for the calling user","execute(code)"],2,"Narrow, typed, authorised.",1),
q("A refund tool was called twice after a timeout. The robust fix is:",["Longer timeouts","Idempotency keys so the server ignores duplicates","A prompt rule","Fewer tools"],1,"Distributed-systems hygiene.",2),
q("Which OpenTelemetry GenAI attribute helps detect denial of wallet?",["gen_ai.tool.name","gen_ai.usage.input_tokens and output_tokens","gen_ai.system","http.status_code"],1,"Token usage per call.",1),
q("Schema validation on tool arguments should:",["Coerce bad values to defaults","Reject invalid arguments and log them","Be skipped for speed","Run on the model side"],1,"Coercion hides attacks and bugs.",1),
q("Why truncate tool results before adding them to the context?",["Readability","Bound cost and limit how much attacker-controlled text enters the context","Required by MCP","To hide errors"],1,"Size limits are a cost and injection control.",2)
],
rubric:{task:"Take the Level 7 RAG + agent project and produce a production-readiness review: retrieval evaluation (recall@k, MRR on 50+ questions), permission model with a test showing a restricted chunk is never retrieved for an unauthorised user, redesigned tool list with schemas and approval rules, loop budgets, idempotency, and a sample trace of one task.",
criteria:[
crit("Retrieval evaluation",25,"None","Anecdotal","Recall@k and MRR on a labelled set","Plus before/after for one improvement (hybrid or reranker)"),
crit("Access control",25,"None or prompt-based","Index-level separation","Chunk ACLs, server-side groups, pre-filtering, fail closed","Plus an automated test for leakage through counts or caches"),
crit("Tool safety",20,"Broad tools","Some validation","Narrow typed tools, server-side destinations, approvals","Plus delegated user tokens and denial tests"),
crit("Reliability",15,"No limits","Step cap only","Step, token and cost budgets plus idempotency","Plus retry policy owned by the orchestrator"),
crit("Observability",15,"None","Logs","OTel GenAI spans for chat and tools","Trace used to explain one failure end to end")
]},
instructor:`<p><b>Teach this order.</b> Measure retrieval, then permissions, then tools, then budgets, then traces. Learners who start with prompt tweaking usually never get to the important parts.</p>`
};
})();
