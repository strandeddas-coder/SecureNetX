def calculate_health_score(critical_count, high_count, medium_count, low_count, info_count, total_open_ports, risky_service_count=0):
    """
    Computes an objective, explainable Security Health Score (0 - 100).
    Higher is safer.
    """
    score = 100.0

    # Severity Deductions with sensible capping
    crit_penalty = min(critical_count * 20.0, 60.0)
    high_penalty = min(high_count * 10.0, 35.0)
    med_penalty  = min(medium_count * 4.0, 20.0)
    low_penalty  = min(low_count * 1.5, 10.0)
    info_penalty = min(info_count * 0.5, 5.0)

    # Attack Surface / Port Exposure Penalties
    if total_open_ports <= 3:
        port_penalty = 0.0
    elif total_open_ports <= 10:
        port_penalty = 3.0
    elif total_open_ports <= 25:
        port_penalty = 7.0
    else:
        port_penalty = 12.0

    # Risky Unencrypted / Exposed Admin Services Penalties
    risky_penalty = min(risky_service_count * 4.0, 16.0)

    total_deductions = crit_penalty + high_penalty + med_penalty + low_penalty + info_penalty + port_penalty + risky_penalty
    final_score = max(0, min(100, round(score - total_deductions)))

    # Determine Rating Category & CSS Styling Badge
    if final_score >= 90:
        category = "Excellent"
        status_color = "#10B981" # Emerald Green
        summary = "Network posture is highly resilient with negligible surface exposure."
    elif final_score >= 75:
        category = "Good"
        status_color = "#3B82F6" # Royal Blue
        summary = "Network exhibits healthy defense with minor non-critical recommendations."
    elif final_score >= 50:
        category = "Moderate"
        status_color = "#F59E0B" # Amber / Warning
        summary = "Moderate exposure detected. Multiple medium or high risks need scheduled remediation."
    elif final_score >= 25:
        category = "Poor"
        status_color = "#F97316" # Orange
        summary = "Significant security deficiencies present. High vulnerability count demands immediate attention."
    else:
        category = "Critical Risk"
        status_color = "#EF4444" # Crimson Red
        summary = "Dangerous vulnerabilities detected (Telnet, unauth DBs, or severe exploits). Urgent lockdown needed."

    return {
        "score": int(final_score),
        "category": category,
        "status_color": status_color,
        "summary": summary,
        "breakdown": {
            "critical_deduction": crit_penalty,
            "high_deduction": high_penalty,
            "medium_deduction": med_penalty,
            "low_deduction": low_penalty,
            "info_deduction": info_penalty,
            "port_exposure_deduction": port_penalty,
            "risky_service_deduction": risky_penalty,
            "total_deductions": total_deductions
        }
    }
