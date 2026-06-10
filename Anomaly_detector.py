import json
import csv
import re
from datetime import datetime
from collections import Counter

# ==========================================
# Load Invoice Dataset
# ==========================================

try:
    with open("invoice_dataset.json", "r") as file:
        invoices = json.load(file)
except FileNotFoundError:
    print("[ERROR] File not found: invoice_dataset.json")
    raise
except json.JSONDecodeError as e:
    print(f"[ERROR] Invalid JSON: {e}")
    raise

print(f"[INFO] Loaded {len(invoices)} invoices")

# ==========================================
# Risk Score Configuration
# ==========================================

RISK_POINTS = {
    "Duplicate Invoice ID":      50,
    "Amount Mismatch":           30,
    "Future Invoice Date":       20,
    "Invalid Invoice Date":      20,
    "High Value Invoice":        40,
    "Missing Customer Info":     15,
    "Negative Invoice Amount":   30,
    "Duplicate Billing Pattern": 40,
    "Customer Spending Spike":   35,
    "Missing Purchase Order":    20,
    "Tax Calculation Mismatch":  25,
    "Credit Limit Exceeded":     40,
    "Outside Business Hours":    15,
    "Invalid Timestamp":         15,
    "Inactive Customer Invoice": 20,
    "Missing Invoice Sequence":  25,
    "Risk Score Candidate":      50,}

# Thresholds for flagging rules
HIGH_VALUE_THRESHOLD     = 500_000   # R4
PO_REQUIRED_THRESHOLD    = 100_000   # R9
BUSINESS_HOURS_START     = 6         # R12: before 06:00 = suspicious
TAX_TOLERANCE            = 1.0       # R10: $1 rounding buffer
SPENDING_SPIKE_MULT      = 3.0       # R8: 3x customer's own average

# ==========================================
# Pre-Computation for storing facts
# ==========================================
# a.Sequence gap detection (for R14)
# Step 1: collect unique numeric IDs, sort them
unique_seq = {}
for inv in invoices:
    inv_id = str(inv.get("invoice_id", "")).strip()
    match = re.search(r"\d+", inv_id)
    if match and inv_id not in unique_seq:
        unique_seq[inv_id] = int(match.group())

sorted_ids = sorted(unique_seq.keys(), key=lambda x: unique_seq[x])

# Step 2: walk the sorted list and find IDs that follow a gap
# e.g. INV0041, INV0043 → INV0042 is missing → INV0043 goes into post_gap_ids
post_gap_ids = set()
for i in range(1, len(sorted_ids)):
    prev_num = unique_seq[sorted_ids[i - 1]]
    curr_num = unique_seq[sorted_ids[i]]
    curr_id  = sorted_ids[i]
    if curr_num - prev_num > 1:
        post_gap_ids.add(curr_id)
        print(f"[INFO] Sequence gap before {curr_id} (expected {prev_num + 1}, got {curr_num})")

# b.Per-customer average spend (for R8) 
# Collect every invoice amount per customer, then average them
customer_amounts = {}
for inv in invoices:
    name   = str(inv.get("customer_name", "")).strip() or "_UNKNOWN_"
    amount = inv.get("total_amount", 0)
    amount = float(amount) if isinstance(amount, (int, float)) else 0.0
    if name not in customer_amounts:
        customer_amounts[name] = []
    customer_amounts[name].append(amount)

customer_avg = {
    name: sum(amounts) / len(amounts)
    for name, amounts in customer_amounts.items()}

# ==========================================
# Main Detection Loop
# ==========================================

anomaly_results      = []
investigation_report = []

seen_invoice_ids  = set()   # tracks IDs we've already processed (R1)
seen_billing_keys = set()   # tracks billing patterns we've already seen (R7)

for invoice in invoices:

    reasons    = []
    risk_score = 0

    # Pull out the fields we'll use repeatedly
    invoice_id    = str(invoice.get("invoice_id", "")).strip()
    customer_name = str(invoice.get("customer_name", "")).strip()
    lookup_name   = customer_name if customer_name else "_UNKNOWN_"
    total_amount  = invoice.get("total_amount", 0)
    total_amount  = float(total_amount) if isinstance(total_amount, (int, float)) else 0.0

    # -------------------------------------------------------------------------
    # R1. Duplicate Invoice ID - Flag only the 2nd+ occurrence, not the original
    # --------------------------------------------------------------------------
    if invoice_id in seen_invoice_ids:
        reasons.append("Duplicate Invoice ID")
        risk_score += RISK_POINTS["Duplicate Invoice ID"]
    seen_invoice_ids.add(invoice_id)

    # ----------------------------------------------------------------
    # R2. Amount Mismatch -subtotal and line_total should always match
    # -----------------------------------------------------------------
    subtotal   = invoice.get("subtotal", 0)
    line_total = invoice.get("line_total", 0)
    if subtotal != line_total:
        reasons.append("Amount Mismatch")
        risk_score += RISK_POINTS["Amount Mismatch"]

    # ------------------------------------------
    # R3. Future or Invalid Invoice Date
    # ------------------------------------------
    raw_date = invoice.get("invoice_date", "")
    try:
        invoice_date = datetime.strptime(str(raw_date), "%Y-%m-%d")
        if invoice_date > datetime.now():
            reasons.append("Future Invoice Date")
            risk_score += RISK_POINTS["Future Invoice Date"]
    except (ValueError, TypeError):
        reasons.append("Invalid Invoice Date")
        risk_score += RISK_POINTS["Invalid Invoice Date"]
        print(f"[WARN] Bad invoice_date '{raw_date}' on {invoice_id}")

    # ------------------------------------------
    # R4. High Value Invoice
    # ------------------------------------------
    if total_amount > HIGH_VALUE_THRESHOLD:
        reasons.append("High Value Invoice")
        risk_score += RISK_POINTS["High Value Invoice"]

    # ------------------------------------------
    # R5. Missing Customer Information
    # ------------------------------------------
    if not customer_name:
        reasons.append("Missing Customer Info")
        risk_score += RISK_POINTS["Missing Customer Info"]

    # ------------------------------------------
    # R6. Negative or Zero Invoice Amount
    # ------------------------------------------
    if total_amount <= 0:
        reasons.append("Negative Invoice Amount")
        risk_score += RISK_POINTS["Negative Invoice Amount"]

    # ------------------------------------------
    # R7. Duplicate Billing Pattern 
    # ------------------------------------------
        #Same customer + date + amount seen more than once Flag only the 2nd+ occurrence, not the original

    billing_key = (lookup_name, invoice.get("invoice_date", ""), total_amount)
    if billing_key in seen_billing_keys:
        reasons.append("Duplicate Billing Pattern")
        risk_score += RISK_POINTS["Duplicate Billing Pattern"]
    seen_billing_keys.add(billing_key)

    # -----------------------------------------------------------------------------------
    # R8. Customer Spending Spike - Flag if this invoice is 3x the customer's own average
    # ------------------------------------------------------------------------------------
    avg_spend = customer_avg.get(lookup_name, 0)
    if avg_spend > 0 and total_amount > avg_spend * SPENDING_SPIKE_MULT:
        reasons.append("Customer Spending Spike")
        risk_score += RISK_POINTS["Customer Spending Spike"]

    # -----------------------------------------------------------------
    # R9. Missing Purchase Order - High-value invoices need a PO number
    # ------------------------------------------------------------------
    po_number = str(invoice.get("po_number", "")).strip()
    if total_amount > PO_REQUIRED_THRESHOLD and not po_number:
        reasons.append("Missing Purchase Order")
        risk_score += RISK_POINTS["Missing Purchase Order"]

    # -----------------------------------------------------------------------------------
    # R10. Tax Calculation Mismatch - Recompute expected tax and compare to stored value
    # ------------------------------------------------------------------------------------
    try:
        taxable_amount = float(invoice.get("taxable_amount", 0))
        tax_rate       = float(invoice.get("tax_rate", 0))
        tax_amount     = float(invoice.get("tax_amount", 0))
        expected_tax   = round(taxable_amount * tax_rate / 100, 2)
        if abs(expected_tax - tax_amount) > TAX_TOLERANCE:
            reasons.append("Tax Calculation Mismatch")
            risk_score += RISK_POINTS["Tax Calculation Mismatch"]
    except (ValueError, TypeError):
        print(f"[WARN] Could not compute tax for {invoice_id}")

    # ------------------------------------------
    # R11. Credit Limit Exceeded
    # ------------------------------------------
    credit_limit = invoice.get("customer_credit_limit", float("inf"))
    if total_amount > credit_limit:
        reasons.append("Credit Limit Exceeded")
        risk_score += RISK_POINTS["Credit Limit Exceeded"]

    # --------------------------------------------------------------------------
    # R12. Outside Business Hours - Invoices created before 06:00 are suspicious
    # --------------------------------------------------------------------------
    raw_ts = invoice.get("created_at", "")
    try:
        created_time = datetime.strptime(str(raw_ts), "%Y-%m-%d %H:%M:%S")
        if created_time.hour < BUSINESS_HOURS_START:
            reasons.append("Outside Business Hours")
            risk_score += RISK_POINTS["Outside Business Hours"]
    except (ValueError, TypeError):
        reasons.append("Invalid Timestamp")
        risk_score += RISK_POINTS["Invalid Timestamp"]
        print(f"[WARN] Bad created_at '{raw_ts}' on {invoice_id}")

    # ------------------------------------------
    # R13. Inactive Customer Invoice
    # ------------------------------------------
    if invoice.get("customer_status") == "Inactive":
        reasons.append("Inactive Customer Invoice")
        risk_score += RISK_POINTS["Inactive Customer Invoice"]

    # ------------------------------------------
    # R14. Missing Invoice Sequence 
    # ------------------------------------------
        #Flag IDs that follow a gap in the sequence Skip duplicates — already penalised by R1

    is_duplicate = invoice_id in seen_invoice_ids - {invoice_id}
    if invoice_id in post_gap_ids and not is_duplicate:
        reasons.append("Missing Invoice Sequence")
        risk_score += RISK_POINTS["Missing Invoice Sequence"]

    # -------------------------------------------------------------------------
    # R15. Composite Risk Pattern - Very large amount + suspiciously small tax
    # --------------------------------------------------------------------------
    tax_amount_raw = invoice.get("tax_amount", 0)
    if total_amount > 700_000 and tax_amount_raw < 5_000:
        reasons.append("Risk Score Candidate")
        risk_score += RISK_POINTS["Risk Score Candidate"]

    # ------------------------------------------
    # Assign Risk Level
    # ------------------------------------------
    if risk_score >= 100:
        risk_level = "Critical"
    elif risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    # ------------------------------------------
    # Store if flagged
    # ------------------------------------------
    if reasons:
        anomaly_results.append({
            "invoice_id":    invoice_id,
            "customer_name": customer_name,
            "risk_score":    risk_score,
            "risk_level":    risk_level,
            "reasons":       ", ".join(reasons),
        })

        detailed = invoice.copy()
        detailed["risk_score"] = risk_score
        detailed["risk_level"] = risk_level
        detailed["reasons"]    = ", ".join(reasons)
        investigation_report.append(detailed)

# ==========================================
# Export Reports
# ==========================================

with open("anomaly_report.csv", "w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=["invoice_id", "customer_name", "risk_score", "risk_level", "reasons"]
    )
    writer.writeheader()
    writer.writerows(anomaly_results)
print("[INFO] anomaly_report.csv written")

if investigation_report:
    with open("anomaly_investigation_report.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=investigation_report[0].keys())
        writer.writeheader()
        writer.writerows(investigation_report)
    print("[INFO] anomaly_investigation_report.csv written")

# ==========================================
# Console Report
# ==========================================

print("\nSUSPICIOUS INVOICES REPORT")
print("=" * 50)

for anomaly in anomaly_results:
    print("-" * 50)
    print(f"Invoice ID : {anomaly['invoice_id']}")
    print(f"Customer   : {anomaly['customer_name']}")
    print(f"Risk Score : {anomaly['risk_score']}")
    print(f"Risk Level : {anomaly['risk_level']}")
    print(f"Reasons    : {anomaly['reasons']}")

# ==========================================
# Summary Dashboard
# ==========================================

level_counts = Counter(a["risk_level"] for a in anomaly_results)

print("\n" + "=" * 50)
print("ANOMALY SUMMARY")
print("=" * 50)
print(f"Total Suspicious Invoices : {len(anomaly_results)}")
print(f"Critical Risk Invoices    : {level_counts['Critical']}")
print(f"High Risk Invoices        : {level_counts['High']}")
print(f"Medium Risk Invoices      : {level_counts['Medium']}")
print(f"Low Risk Invoices         : {level_counts['Low']}")
print("=" * 50)
