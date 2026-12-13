
import re

# ScamShield MVP - Rule-based Detection
# Experimental indicators, not a trained AI model.

PATTERNS = {
    "urgency": {
        "pattern": (
            r"ด่วน|ทันที|ภายในวันนี้|รีบดำเนินการ|"
            r"urgent|immediately|act now"
        ),
        "advice": (
            "อย่ารีบดำเนินการ ควรตรวจสอบข้อมูลก่อน"
        )
    },

    "credential_request": {
        "pattern": (
            r"รหัสผ่าน|รหัส otp|รหัสยืนยัน|"
            r"password|passcode|one.time.password|\botp\b"
        ),
        "advice": (
            "ห้ามเปิดเผยรหัสผ่านหรือ OTP ให้ผู้อื่น"
        )
    },

    "payment_pressure": {
        "pattern": (
            r"โอนเงิน|ชำระเงิน|ค่าธรรมเนียม|"
            r"transfer money|pay now|payment"
        ),
        "advice": (
            "ตรวจสอบคำขอชำระเงินผ่านช่องทางทางการ"
        )
    },

    "prize_scam": {
        "pattern": (
            r"ถูกรางวัล|รับเงินฟรี|ได้รับรางวัล|"
            r"claim your prize|you are a winner|free money"
        ),
        "advice": (
            "ระวังการหลอกให้จ่ายเงินเพื่อรับรางวัล"
        )
    },

    "suspicious_link": {
        "pattern": (
            r"https?://|www\.|คลิกลิงก์|กดลิงก์|"
            r"click here|open this link"
        ),
        "advice": (
            "อย่ากดลิงก์ที่ไม่รู้จัก "
            "ควรตรวจสอบเว็บไซต์จากช่องทางทางการ"
        )
    },

    "account_threat": {
        "pattern": (
            r"บัญชี.*ถูกระงับ|บัญชี.*ปิด|"
            r"account.*suspended|account.*blocked"
        ),
        "advice": (
            "ติดต่อหน่วยงานผ่านแอปหรือเบอร์ทางการ"
        )
    }
}


def analyze_text(text: str) -> dict:
    matches = []

    for name, item in PATTERNS.items():
        if re.search(item["pattern"], text, re.IGNORECASE):
            matches.append({
                "indicator": name,
                "advice": item["advice"]
            })

    score = min(len(matches) * 20, 100)

    if score >= 60:
        risk_level = "high"
    elif score >= 20:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "risk_level": risk_level,
        "score": score,
        "total_indicators": len(matches),
        "detected_indicators": [
            item["indicator"] for item in matches
        ],
        "recommendations": [
            item["advice"] for item in matches
        ],
        "disclaimer": (
            "This is an experimental rule-based "
            "detection system. Results are not proof "
            "of fraud or safety."
        )
}
      
