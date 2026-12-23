def score(ds):
    with torch.no_grad():
        return torch.sigmoid(model(torch.tensor([encode(d) for d in ds]))).tolist()
for d, s in zip(["github.com", "securebankmail.com", "xkqjvbwplmzt.info", "qwhzvmd.biz"], score(["github.com", "securebankmail.com", "xkqjvbwplmzt.info", "qwhzvmd.biz"])):
    print(f"{d:22s} DGA probability {s:.3f}")
dict_dga = [dga_dictionary(10**6 + i) for i in range(500)]
print("recall on dictionary DGA:", sum(s > 0.5 for s in score(dict_dga)) / len(dict_dga))
