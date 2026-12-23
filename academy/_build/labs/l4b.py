# the risk score of an event: risk = tanh(w1*x1 + w2*x2 + b)
x1, x2 = Value(2.0), Value(-1.0)            # two features of one event
w1, w2, b = Value(0.5), Value(1.5), Value(0.1)
risk = (w1 * x1 + w2 * x2 + b).tanh()
risk.backward()
print(risk)
print("w1.grad =", round(w1.grad, 4), "| w2.grad =", round(w2.grad, 4), "| b.grad =", round(b.grad, 4))
