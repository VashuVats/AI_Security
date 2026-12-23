class Neuron:
    def __init__(self, n_in):
        self.w = [Value(random.uniform(-1, 1)) for _ in range(n_in)]
        self.b = Value(0.0)
    def __call__(self, x):
        return sum((wi * xi for wi, xi in zip(self.w, x)), self.b).tanh()
    def params(self): return self.w + [self.b]
class MLP:
    def __init__(self, sizes):
        self.layers = [[Neuron(sizes[i]) for _ in range(sizes[i + 1])] for i in range(len(sizes) - 1)]
    def __call__(self, x):
        for layer in self.layers:
            x = [n(x) for n in layer]
        return x[0] if len(x) == 1 else x
    def params(self): return [p for layer in self.layers for n in layer for p in n.params()]

random.seed(0)
# tiny dataset: [failed_logins_scaled, new_country] -> +1 suspicious / -1 normal
X = [[0.1, 0], [0.2, 0], [0.9, 1], [0.8, 0], [0.05, 1], [0.95, 1], [0.3, 0], [0.7, 1]]
Y = [-1, -1, 1, 1, -1, 1, -1, 1]
net = MLP([2, 4, 4, 1])
print("parameters:", len(net.params()))
for step in range(60):
    preds = [net(x) for x in X]
    loss = sum((p - y) ** 2 for p, y in zip(preds, Y))      # mean squared error (summed)
    for p in net.params(): p.grad = 0.0                      # 1. reset gradients
    loss.backward()                                          # 2. backpropagation
    for p in net.params(): p.data -= 0.05 * p.grad           # 3. gradient descent step
    if step % 10 == 0 or step == 59: print(f"step {step:2d}  loss {loss.data:.4f}")
print([round(net(x).data, 2) for x in X])
