import random, string, torch, torch.nn as nn
random.seed(0); torch.manual_seed(0)
WORDS = ("cloud secure data shop news blue river green market smart home tech mail light fast star book food "
         "travel health bank pay net city art music game live team code open my world best good daily").split()
def benign():
    d = "".join(random.sample(WORDS, random.choice([1, 2, 2, 3])))
    return d + (str(random.randint(1, 99)) if random.random() < .1 else "") + random.choice([".com", ".net", ".org", ".io"])
def dga_random(seed):                       # classic DGA: pseudo-random letters from a seed (e.g. the date)
    r = random.Random(seed)
    return "".join(r.choice(string.ascii_lowercase) for _ in range(r.randint(10, 20))) + r.choice([".com", ".net", ".info", ".biz"])
def dga_dictionary(seed):                   # dictionary DGA: glues real words together (Suppobox-style)
    r = random.Random(seed)
    return "".join(r.sample(WORDS, 2)) + r.choice([".com", ".net"])
domains = [benign() for _ in range(6000)] + [dga_random(i) for i in range(6000)]
labels  = [0] * 6000 + [1] * 6000
print(domains[:3], domains[-3:])
