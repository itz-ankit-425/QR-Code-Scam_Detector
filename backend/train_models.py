# backend/train_models.py
import random
import joblib
import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import tensorflow as tf

def featurize(text):
    return [
        len(text),
        text.count("."),
        int("http" in text),
        int("upi" in text or "pa=" in text),
        sum(c.isdigit() for c in text)
    ]

# toy dataset
benign = [
    "https://www.paytm.com/home",
    "https://amazon.in/product/1",
    "https://yourbank.co.in/login"
]
mal = [
    "http://paytm-secure.xyz/login",
    "http://xn--paytm-abc.co/login",
    "http://192.168.1.2/malware"
]

X = []
y = []
for _ in range(500):
    s = random.choice(benign) + "?id="+str(random.randint(1,10000))
    X.append(featurize(s)); y.append(0)
for _ in range(500):
    s = random.choice(mal) + "/"+str(random.randint(1,9999))
    X.append(featurize(s)); y.append(1)

# scikit-learn
clf = RandomForestClassifier(n_estimators=100, random_state=42)
clf.fit(X,y)
joblib.dump(clf, "sk_model.joblib")
print("Saved sk_model.joblib")

# TensorFlow: tiny model to mimic classifier
X = np.array(X)
y = np.array(y)
model = tf.keras.Sequential([
    tf.keras.layers.Input(shape=(X.shape[1],)),
    tf.keras.layers.Dense(32, activation="relu"),
    tf.keras.layers.Dense(16, activation="relu"),
    tf.keras.layers.Dense(1, activation="sigmoid")
])
model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
model.fit(X, y, epochs=6, batch_size=32, validation_split=0.1)
model.save("tf_model")
print("Saved TensorFlow model in tf_model/")
