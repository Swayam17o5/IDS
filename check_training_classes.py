#!/usr/bin/env python3
import numpy as np
import joblib
import json

X_train = joblib.load('X_train.pkl')
y_train = joblib.load('y_train.pkl')

print(f'X_train shape: {X_train.shape}')
print(f'y_train shape: {y_train.shape}')
print(f'Unique classes: {sorted(np.unique(y_train))}')

with open('models/cicids2017/label_mapping.json') as f:
    labels = {int(k): v for k, v in json.load(f).items()}

print('\nClass distribution:')
for cls_idx in sorted(np.unique(y_train)):
    count = np.sum(y_train == cls_idx)
    cls_name = labels.get(cls_idx, 'UNKNOWN')
    pct = count / len(y_train) * 100
    print(f'  {cls_idx:2d}. {cls_name:20s} {count:8d} ({pct:5.1f}%)')

dos_hulk_idx = [k for k, v in labels.items() if v == 'DoS Hulk'][0]
print(f'\nDoS Hulk ({dos_hulk_idx}): {np.sum(y_train == dos_hulk_idx)} samples')
