from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
for name, model in [("logistic regression", LogisticRegression(max_iter=2000)),
                    ("random forest", RandomForestClassifier(n_estimators=200, random_state=42))]:
    model.fit(X_train, y_train); pred = model.predict(X_test)
    print(f"--- {name}"); print(confusion_matrix(y_test, pred)); print(classification_report(y_test, pred, digits=3))
imp = pd.Series(model.feature_importances_, index=X.columns).sort_values(ascending=False)
print(imp.round(3))
