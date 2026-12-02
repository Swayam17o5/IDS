# AegisNIDS SHAP Explainability & Analysis Guide

This guide documents the **Complete 5-Plot SHAP Analysis Suite** generated directly from the trained XGBoost model and authentic CICIDS2017 traffic captures.

All high-resolution figures are located in:
`C:\Major Project\IDS\docs\shap_plots`

---

## 📋 Figures Summary & Viva Talking Points

### 1. Global SHAP Beeswarm Plot (`01_shap_beeswarm_global.png`)
* **What it shows:** Distribution of SHAP values across all 77 features for hundreds of genuine test flows.
* **Viva Question:** *"How do you know the model isn't just memorizing arbitrary values?"*
* **Examiner Answer:** *"The beeswarm plot demonstrates that the model learns genuine Layer-4 and Layer-7 protocol characteristics. High backward packet lengths and abnormal inter-arrival times consistently pull predictions toward attack classifications, matching real-world DoS and port scanning behaviors."*

### 2. Multi-Class Stacked Feature Importance (`02_shap_multiclass_bar.png`)
* **What it shows:** Mean absolute SHAP values across the top 16 features, partitioned by attack class (Benign, DoS Hulk, PortScan, DDoS).
* **Viva Question:** *"Does your model rely on the same features for all attack types?"*
* **Examiner Answer:** *"No. As visualized in our stacked multi-class SHAP plot, PortScan relies predominantly on Destination Port and TCP SYN flag distributions, whereas volumetric DoS Hulk and DDoS attacks are driven by Bwd Packet Length Total and Header Length metrics."*

### 3. Local Incident Waterfall Plot (`03_shap_waterfall_attack_incident.png`)
* **What it shows:** The exact step-by-step mathematical path from base value $E[f(x)]$ to prediction $f(x)$ for an individual security alert.
* **Viva Question:** *"Can a SOC analyst audit why a specific alert was fired?"*
* **Examiner Answer:** *"Yes. Every alert in AegisNIDS generates a mathematical waterfall decomposition. Analysts can trace the exact probability contribution of each feature for that specific network flow."*

### 4. Interactive & Static Force Plot (`04_shap_force_plot.html` & `.png`)
* **What it shows:** Visual push-pull equilibrium of supporting (red) vs opposing (blue) features.
* **Viva Question:** *"How does this help reduce alert fatigue in a Security Operations Center?"*
* **Examiner Answer:** *"The force plot gives triage analysts an immediate visual balance of evidence, separating benign protocol attributes from anomalous attack payloads."*

### 5. SHAP Dependence Plot with Feature Interaction (`05_shap_dependence_interaction.png`)
* **What it shows:** Non-linear threshold relationships and two-feature interactions (`Init Bwd Win Bytes` vs `Bwd Packet Length Mean`).
* **Viva Question:** *"Are feature effects linear in your model?"*
* **Examiner Answer:** *"No, tree ensembles capture complex non-linear protocol dependencies. The dependence plot reveals sharp inflection thresholds in TCP window allocation where the attack likelihood surges."*

### 6. Multi-Flow Decision Plot (`06_shap_decision_attack_burst.png`)
* **What it shows:** 16 consecutive flows during an attack burst converging toward the alert threshold.
* **Viva Question:** *"How does the model perform over a continuous attack session?"*
* **Examiner Answer:** *"The decision plot proves model consistency across consecutive packets in an attack burst, demonstrating that detection remains robust across sustained attack bursts."*

---

## 🚀 How to View the Gallery
Open the interactive gallery in any web browser:
`C:\Major Project\IDS\docs\shap_plots\index.html`
