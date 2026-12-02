# SHAP Graphs Visibility Fix - Deep Explain Section

## Problem Identified
The SHAP graphs were not visible in the deep explain section due to **relative path resolution issues**. The HTML file referenced images with relative paths that may not resolve correctly when:
- Opened from different contexts (artifacts viewer, web server, file system)
- Served from different base paths
- Accessed from nested URL structures

## Solution Implemented

### 1. **Dynamic Asset Path Resolution**
Added JavaScript that automatically detects and resolves the correct asset path:

```javascript
const ASSET_PATHS = [
  './',                    // Current directory
  '../shap_plots/',        // From docs/ directory
  './shap_plots/',         // From IDS/ root
  '/docs/shap_plots/',     // From web server root
];
```

The script tries each path in order until it finds the images.

### 2. **Enhanced Image Loading**
- Added `loading="lazy"` attribute to all images for better performance
- Implemented error handling that displays diagnostic messages if images fail to load
- Added visual feedback for loading states

### 3. **Error Diagnostics**
If an image fails to load, the page now displays:
```
⚠️ Image failed to load: [filename]
Searched paths: [list of all attempted paths]
```

This helps diagnose path issues quickly.

## Files Updated

### `docs/shap_plots/index.html`
**Changes:**
- ✅ Added JavaScript `findAssetPath()` function
- ✅ Added `initializeImages()` function to resolve paths at runtime
- ✅ Added error handling and visual feedback
- ✅ Added `loading="lazy"` to all images
- ✅ Added CSS for `.loading-error` display state

### CSS Additions
```css
.loading-error {
  background: rgba(239, 68, 68, 0.1);
  border: 1px solid rgba(239, 68, 68, 0.3);
  border-radius: 8px;
  padding: 16px;
  color: #fca5a5;
  font-size: 13px;
  margin: 10px 0;
  display: none;
}

.loading-error.show {
  display: block;
}
```

## Testing the Fix

### Local File System
```bash
# Navigate to the docs/shap_plots directory
cd c:\Major Project\IDS\docs\shap_plots

# Open in browser
start index.html

# Images should now load from ./
```

### Web Server
```bash
# Serve from IDS root
python -m http.server 8000 --directory c:\Major Project\IDS

# Access at http://localhost:8000/docs/shap_plots/index.html

# OR serve from docs directory
python -m http.server 8000 --directory c:\Major Project\IDS\docs

# Access at http://localhost:8000/shap_plots/index.html
```

### Kiro Artifact Viewer
The dynamic path resolution handles artifact viewer contexts automatically.

## SHAP Graphs Available

| # | Plot | File | Type | Purpose |
|---|------|------|------|---------|
| 1 | Global SHAP Beeswarm | `01_shap_beeswarm_global.png` | PNG (352 KB) | Global feature importance distribution |
| 2 | Multi-Class Bar Chart | `02_shap_multiclass_bar.png` | PNG (243 KB) | Per-class feature importance comparison |
| 3 | Waterfall (Incident) | `03_shap_waterfall_attack_incident.png` | PNG (316 KB) | Local explanation for single alert |
| 4 | Force Plot | `04_shap_force_plot.png` + `.html` | PNG (213 KB) + Interactive HTML | Push-pull feature balance |
| 5 | Dependence Plot | `05_shap_dependence_interaction.png` | PNG (128 KB) | Feature interaction analysis |
| 6 | Decision Plot | `06_shap_decision_attack_burst.png` | PNG (762 KB) | Multi-flow attack trajectory |

## Integration with Deep Explain Section

The deep explain endpoint should reference the SHAP visualization gallery:

```typescript
// In your API response or frontend
{
  "shap_visualizations": {
    "gallery_url": "/docs/shap_plots/index.html",
    "plots": [
      {
        "id": "beeswarm",
        "title": "Global SHAP Beeswarm Plot",
        "image": "/docs/shap_plots/01_shap_beeswarm_global.png"
      },
      // ... more plots
    ]
  }
}
```

## Troubleshooting

### Images Still Not Visible?

1. **Check browser console** (F12):
   - Look for 404 errors or failed requests
   - Check Network tab to see actual request URLs

2. **Verify file locations**:
   ```powershell
   Get-ChildItem "c:\Major Project\IDS\docs\shap_plots\*.png"
   ```

3. **Check permissions**:
   - Ensure PNG files are readable
   - Check file access permissions

4. **Browser caching**:
   - Clear browser cache (Ctrl+Shift+Del)
   - Do a hard refresh (Ctrl+F5)
   - Try an incognito/private window

5. **Cross-origin issues** (if served from different domain):
   - Ensure proper CORS headers are configured
   - Consider embedding images as base64 if needed

## Future Improvements

### Option 1: Base64 Embedded Images
For absolute reliability in any context, convert PNG files to base64:

```python
import base64

for filename in ["01_shap_beeswarm_global.png", ...]:
    with open(filename, 'rb') as f:
        encoded = base64.b64encode(f.read()).decode()
        print(f"data:image/png;base64,{encoded[:50]}...")
```

Then embed directly in HTML:
```html
<img src="data:image/png;base64,iVBORw0KGgoAAAANS..." alt="...">
```

### Option 2: Serve from CDN
Upload SHAP visualizations to a CDN (AWS S3, Azure Blob Storage, etc.)

### Option 3: Generate SVG Versions
The script already generates SVG versions (`.svg` files). These can be inlined in HTML without path issues:
```html
<img src="01_shap_beeswarm_global.svg" alt="...">
```

## References

- **SHAP Documentation**: https://shap.readthedocs.io/
- **CICIDS2017 Dataset**: https://www.unb.ca/cic/datasets/ids-2017.html
- **TreeSHAP**: Lundberg, S.M., Erion, G.G., Lee, S.I. (2019)

## Questions?

For issues or questions about the SHAP visualizations:
1. Check the `generate_all_shap_plots.py` script
2. Review SHAP calculation in `attribution_investigation.py`
3. Consult the SHAP analysis guide: `SHAP_ANALYSIS_GUIDE.md`
