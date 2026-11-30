import re


def analyze_email(subject, body, sender=""):
    risk_score = 0
    flags = []
    full_text = f"{subject} {body}".lower()

    # 1. Check for Urgent / Threatening Language
    urgent_keywords = [
        "urgent",
        "immediately",
        "act now",
        "suspended",
        "unauthorized",
        "24 hours",
        "account locked",
        "verify your account",
        "final warning",
    ]
    found_urgent = [word for word in urgent_keywords if word in full_text]
    if found_urgent:
        risk_score += 2
        flags.append(
            f"Urgent/threatening language detected: {', '.join(found_urgent)}"
        )

    # 2. Check for Sensitive Data Requests
    sensitive_keywords = [
        "password",
        "ssn",
        "social security",
        "credit card",
        "bank account",
        "pin",
        "otp",
        "login credentials",
        "cvv",
    ]
    found_sensitive = [word for word in sensitive_keywords if word in full_text]
    if found_sensitive:
        risk_score += 3
        flags.append(
            f"Requests sensitive information: {', '.join(found_sensitive)}"
        )

    # 3. Check for Suspicious / Unknown Links
    urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", full_text)
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]
    if urls:
        risk_score += 1
        flags.append(f"Contains {len(urls)} link(s): {', '.join(urls)}")
        for url in urls:
            if any(short in url for short in shorteners):
                risk_score += 2
                flags.append(f"Shortened URL detected (high risk): {url}")
            if re.search(r"https?://\d+\.\d+\.\d+\.\d+", url):
                risk_score += 2
                flags.append(f"Direct IP-based URL detected: {url}")

    # 4. Check Sender Domain Mismatch / Suspicious Sender
    if sender and any(
        term in sender.lower() for term in ["support", "admin", "security"]
    ):
        if any(
            free in sender.lower()
            for free in ["@gmail.com", "@yahoo.com", "@hotmail.com"]
        ):
            risk_score += 2
            flags.append(
                "Official-sounding sender using a free public email domain."
            )

    # Classify Risk Level
    if risk_score == 0:
        risk_level = "Low Risk (Safe)"
    elif risk_score <= 3:
        risk_level = "Moderate Risk (Suspicious)"
    else:
        risk_level = "High Risk (Likely Phishing)"

    return risk_level, risk_score, flags


def main():
    print("--- Email Risk Analyzer ---")
    sender = input("Enter sender email address (optional): ").strip()
    subject = input("Enter email subject: ").strip()
    print(
        "Enter email body (press Enter twice when finished):"
    )

    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    body = "\n".join(lines)

    risk_level, score, flags = analyze_email(subject, body, sender)

    print(f"\nRisk Assessment: {risk_level} (Score: {score})")
    if flags:
        print("Detected Warning Signs:")
        for flag in flags:
            print(f"- {flag}")
    else:
        print("No obvious phishing or high-risk patterns found.")


if __name__ == "__main__":
    main()
