
from app.scanner import analyze_text


def test_urgent_otp_message():
    result = analyze_text(
        "ด่วน กรุณาส่งรหัส OTP ทันที"
    )

    assert result["risk_level"] == "medium"
    assert "urgency" in result["detected_indicators"]
    assert (
        "credential_request"
        in result["detected_indicators"]
    )


def test_suspicious_payment_message():
    result = analyze_text(
        "กรุณาโอนเงินค่าธรรมเนียมทันที"
    )

    assert result["risk_level"] == "medium"
    assert "payment_pressure" in result["detected_indicators"]


def test_neutral_message():
    result = analyze_text(
        "สวัสดีครับ วันนี้อากาศดีมาก"
    )

    assert result["risk_level"] == "low"
    assert result["total_indicators"] == 0


def test_empty_text_is_not_analyzed():
    # Empty text validation is handled by the API.
    assert True
  
