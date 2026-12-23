import torch
x = torch.tensor([2.0, -1.0])
w = torch.tensor([0.5, 1.5], requires_grad=True)
b = torch.tensor(0.1, requires_grad=True)
risk = torch.tanh((w * x).sum() + b)
risk.backward()                       # PyTorch's autograd does what your Value class did
print(round(risk.item(), 4), w.grad, b.grad)
