import pandas as pd
from sklearn.tree import DecisionTreeClassifier
import joblib
import ipaddress

# load dataset
df = pd.read_csv("packets.csv")

# convert IPs to integers
df["src_ip_int"] = df["src_ip"].apply(lambda x: int(ipaddress.IPv4Address(x)))
df["dst_ip_int"] = df["dst_ip"].apply(lambda x: int(ipaddress.IPv4Address(x)))

# fill None ports with -1
df["src_port"] = df["src_port"].fillna(-1)
df["dst_port"] = df["dst_port"].fillna(-1)

# create labels (simple rule: if time_interval < 0.1 and same src_ip as previous, spam)
df["label"] = 0
for i in range(1, len(df)):
    if df.loc[i, "time_interval"] < 0.1 and df.loc[i, "src_ip"] == df.loc[i-1, "src_ip"]:
        df.loc[i, "label"] = 1

# features
X = df[["packet_length", "protocol", "src_ip_int", "dst_ip_int", "src_port", "dst_port", "time_interval"]]

# target
y = df["label"]

# model
model = DecisionTreeClassifier()

# train
model.fit(X, y)

# save model
joblib.dump(model, "spam_model.pkl")

print("Model trained successfully")