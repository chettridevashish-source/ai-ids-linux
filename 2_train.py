import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split

from sklearn.ensemble import RandomForestClassifier

import joblib
from sklearn.metrics import classification_report,confusion_matrix

FEATURE_COLS = [
    "frame.time_delta",
    "ip.proto",
    "tcp.dstport",
    "udp.dstport",
    "frame.len",
    "tcp.flags",
]

def parse_hex_flag(val):
    if pd.isna(val) or str(val).strip() == "":
        return 0
    return int(str(val).split(",")[0],16)


def load_and_clean(csv_path,label):
    df = pd.read_csv(csv_path)
    df = df.drop(columns=["ip.src","ip.dst"],errors="ignore")
    df["tcp.flags"] = df["tcp.flags"].apply(parse_hex_flag)
    df = df.fillna(0.0)

    clean_df = df[FEATURE_COLS].astype(np.float32).copy()
    clean_df["label"] = label
    return clean_df

benign_df = load_and_clean("data/benign.csv",label=0)
attack_df = load_and_clean("data/scan_attack.csv",label=1)
dataset = pd.concat([benign_df,attack_df],ignore_index=True)

print("Dataset Sample: ",dataset.shape)
print("\nSample Benign Rows: \n",dataset[dataset["label"] == 0].head(2))
print("\nSample Attack Rows: \n",dataset[dataset["label"] == 1].head(2))

# STAGE-2: Splitting Training Testing Dataset

X = dataset[FEATURE_COLS]
y = dataset["label"]

X_train,X_test,y_train,y_test = train_test_split(
	X,y,
	test_size=0.2,
	random_state=42,
	stratify=y
)
print(f"\nTraining packets: {X_train.shape[0]} | Testing packets: {X_test.shape[0]}")
print("Attack ratio in train:", round(y_train.mean(), 4))
print("Attack ratio in test: ", round(y_test.mean(), 4))


# STAGE-3: Initialize & Train the model

	# A Single Decision tree does if else and gets a direct answer,
	# Here n_estimators do 100 df tree calcN and vote by majority for each packet
	# Tree based models excel on Tabular data ,slicing on them  orthogonally w/o needing feature scaling
model = RandomForestClassifier(
	n_estimators = 100,	# 100 Trees.
	max_depth = 12,
	# Infinite depth will split the packet will every leaf classifies every packet i.e  overfitting hence we limit the depth.

	class_weight = "balanced", # Forces the model to give higher priority to the 26% minorirty packets and misclassifying them could be fatal
	random_state = 42,
	n_jobs = -1 # 100 trees r built independently , so -1 allows all CPU to run parallel.
)
model.fit(X_train,y_train)
print("\t\t\t-------------TRAINING COMPLETED----------------")

# STAGE-4:  EVALUATE on Unseen data

y_pred = model.predict(X_test)

print("\n--- Confusion Matrix ---")
print(confusion_matrix(y_test, y_pred))

print("\n--- Classification Report ---")
print(classification_report(y_test, y_pred, target_names=["Benign (0)", "Scan Attack (1)"]))

print("\n--- Feature Importances ---")
for name, importance in sorted(zip(FEATURE_COLS, model.feature_importances_), key=lambda x: x[1], reverse=True):
    print(f"{name:<18}: {importance:.4f}")

joblib.dump(model, "ids_rf_model.joblib")
print("\nSaved trained model to ids_rf_model.joblib")
