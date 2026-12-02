import pandas as pd
df = pd.read_csv('Wednesday-workingHours.pcap_ISCX.csv')
print('Total columns:', len(df.columns))
print('\nFirst 10 column names:')
for i, col in enumerate(df.columns[:10]):
    print(f'  [{i}] {col!r}')
print('\nLast 5 column names:')
for i, col in enumerate(df.columns[-5:]):
    print(f'  [{len(df.columns)-5+i}] {col!r}')
