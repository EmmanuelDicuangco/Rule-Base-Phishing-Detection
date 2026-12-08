"""Run with: python phishing_lab.py development   or   python phishing_lab.py test"""

import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

KNOWN_DOMAINS = {"campus.invalid", "library.invalid", "training.invalid"}
WEIGHTS = {
    "link": 3, "urgent": 1, "password": 4,
    "sender": 2, "personal": 2, "attachment": 1,
}
THRESHOLD = 4


def get_indicators(email):
    """Turn the email fields into six True/False values."""
    text = (email["subject"] + " " + email["body"]).lower()
    sender_domain = email["sender"].split("@")[-1].lower()
    return {
        "link": any(urlsplit(url).hostname not in KNOWN_DOMAINS for url in email["links"]),
        "urgent": any(word in text for word in ("urgent", "act now", "today only", "immediately")),
        "password": any(phrase in text for phrase in (
            "enter your password", "send your password", "confirm your password",
        )),
        "sender": sender_domain not in KNOWN_DOMAINS,
        "personal": any(phrase in text for phrase in (
            "send your student id", "provide your date of birth", "enter your bank details",
        )),
        "attachment": any(name.lower().endswith((".zip", ".exe", ".docm", ".xlsm"))
                          for name in email["attachments"]),
    }


def fixed_classify(flags):
    """Return the class and the first rule that matched."""
    if flags["password"]:
        return "phishing", "R1"
    if flags["link"] and (flags["sender"] or flags["urgent"]):
        return "phishing", "R2"
    if flags["personal"] and flags["sender"]:
        return "phishing", "R3"
    if flags["attachment"] and flags["sender"]:
        return "phishing", "R4"
    return "legitimate", "none"


def weighted_classify(flags):
    """Add the weights of the indicators that are present."""
    score = 0
    for indicator in WEIGHTS:
        if flags[indicator]:
            score += WEIGHTS[indicator]
    if score >= THRESHOLD:
        return "phishing", score
    return "legitimate", score


def get_outcome(expected, predicted):
    if expected == "phishing":
        return "TP" if predicted == "phishing" else "FN"
    return "FP" if predicted == "phishing" else "TN"


def percent(numerator, denominator):
    if denominator == 0:
        return "N/A"
    return f"{numerator / denominator:.1%}"


def summarise(rows, outcome_column):
    outcomes = [row[outcome_column] for row in rows]
    tp = outcomes.count("TP")
    tn = outcomes.count("TN")
    fp = outcomes.count("FP")
    fn = outcomes.count("FN")
    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "accuracy": percent(tp + tn, len(rows)),
        "precision": percent(tp, tp + fp),
        "recall": percent(tp, tp + fn),
    }


def run(split):
    folder = Path(__file__).resolve().parent
    emails = json.loads((folder / f"{split}.json").read_text(encoding="utf-8"))
    rows = []
    for email in emails:
        flags = get_indicators(email)
        fixed_label, rule = fixed_classify(flags)
        weighted_label, score = weighted_classify(flags)
        expected = email["expected"]  # The label is used only to check predictions.
        rows.append({
            "id": email["id"], "expected": expected,
            "indicators": [name for name in flags if flags[name]],
            "fixed": fixed_label, "rule": rule,
            "weighted": weighted_label, "score": score,
            "fixed_outcome": get_outcome(expected, fixed_label),
            "weighted_outcome": get_outcome(expected, weighted_label),
        })

    output = {
        "split": split, "email_count": len(rows), "predictions": rows,
        "fixed": summarise(rows, "fixed_outcome"),
        "weighted": summarise(rows, "weighted_outcome"),
    }
    filename = folder / f"{split}_output.json"
    filename.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"{split.title()} set: {len(rows)} emails")
    for method in ("fixed", "weighted"):
        summary = output[method]
        print(method.title(), ", ".join(f"{name} {value}" for name, value in summary.items()))
    print(f"Saved {filename.name}")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("development", "test"):
        sys.exit("Use: python phishing_lab.py development   or   python phishing_lab.py test")
    run(sys.argv[1])
