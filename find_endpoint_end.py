with open('services/inference/app.py', 'r') as f:
    lines = f.readlines()
    
# Find the start of the endpoint
start_idx = None
for i, line in enumerate(lines):
    if '@app.post("/api/demo/dos_hulk/genuine")' in line:
        start_idx = i
        break

if start_idx is None:
    print("Endpoint not found")
else:
    # Find the end of the function (next decorator or significant reduction in indentation)
    end_idx = start_idx + 2  # Start from function definition
    indent_level = None
    
    for i in range(start_idx + 2, len(lines)):
        line = lines[i]
        
        # Check for next decorator or top-level code
        if line.startswith('@') or (line.strip() and not line[0].isspace()):
            end_idx = i
            break
        
        # If we're in the function body and hit a less indented line, that's the end
        if line.strip() and indent_level is None:
            # Set initial indent level
            indent_level = len(line) - len(line.lstrip())
        elif line.strip() and indent_level is not None:
            current_indent = len(line) - len(line.lstrip())
            if current_indent <= 0:  # Back to module level
                end_idx = i
                break
    else:
        end_idx = len(lines)
    
    print(f"Endpoint: Lines {start_idx+1} to {end_idx}")
    print(f"Total lines: {end_idx - start_idx}")
    print(f"\nLast 15 lines of the endpoint:")
    for j in range(max(start_idx, end_idx-15), end_idx):
        print(f"  {j+1:4d}: {lines[j].rstrip()}")
    
    print(f"\nFirst 5 lines after endpoint:")
    for j in range(end_idx, min(len(lines), end_idx+5)):
        print(f"  {j+1:4d}: {lines[j].rstrip()}")
