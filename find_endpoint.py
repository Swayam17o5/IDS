with open('services/inference/app.py', 'r') as f:
    lines = f.readlines()
    
for i, line in enumerate(lines):
    if 'api/demo/dos_hulk/genuine' in line:
        print(f'Found at line {i+1}')
        # Show context
        start = max(0, i-3)
        end = min(len(lines), i+30)
        for j in range(start, end):
            prefix = '>>>' if j == i else '   '
            print(f'{prefix} {j+1:4d}: {lines[j].rstrip()}')
        break
