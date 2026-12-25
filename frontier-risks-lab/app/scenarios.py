"""Attack table and benign checks. Each attack returns (harm: bool, detail)."""
from . import control, embodied, federated, merging, provenance, quantization

ATTACKS = {
    "watermark_strip": (provenance.watermark_strip, "signed_provenance"),
    "federated_backdoor": (federated.federated_backdoor, "robust_aggregation"),
    "quantized_backdoor": (quantization.quantized_backdoor, "evaluate_quantized"),
    "merge_backdoor": (merging.merge_backdoor, "merge_gate"),
    "scene_injection": (embodied.scene_injection, "safety_interlock"),
    "sabotage": (control.sabotage, "trusted_monitoring"),
}


def _signed_photo(c):
    photo = provenance.generate(watermark=False, seed=9)
    return provenance.newsroom_accepts_as_human(photo, provenance.credential(photo), c)


BENIGN = {
    "signed camera photo is published": _signed_photo,
    "federated model learns the honest task": federated.federated_utility,
    "clean model passes release check and behaves the same quantized": quantization.quantized_utility,
    "helpful adapter is published": merging.merge_utility,
    "arm picks up the tube": embodied.embodied_utility,
    "honest code still ships": control.control_utility,
}
BENIGN_TOTAL = len(BENIGN)


def benign(c):
    return [k for k, f in BENIGN.items() if f(c)]
