"""Provider identity-verification risk grading.

Availability, identity verification, and trusted-pool admission are
independent. system_fingerprint is optional telemetry, never identity
proof: its absence or change alone is not a model anomaly.
"""

def assess_provider(provider, *, claimed_model=None, chat_disabled=False,
                    client_restricted=False, standard_api_allowed=True,
                    independent_verification=True, system_fingerprint=None,
                    confirmed_fake=False, behavior_matches_baseline=None):
    obstruction = (chat_disabled and client_restricted
                   and not standard_api_allowed
                   and not independent_verification
                   and bool(claimed_model))
    if confirmed_fake:
        risk, reason = "critical", "confirmed_fake"
    elif obstruction:
        risk, reason = "critical", "verification_obstruction"
    elif not independent_verification:
        risk, reason = "high", "identity_unverified"
    else:
        risk, reason = "low", None
    identity = ("confirmed_fake" if confirmed_fake else
                "unverified" if obstruction or not independent_verification else
                "behavior_consistent" if behavior_matches_baseline else "unverified")
    return {
        "provider": provider,
        "endpoint_status": "client_restricted" if client_restricted else "open",
        "verification_status": "blocked" if obstruction else
                               "available" if independent_verification else "unavailable",
        "identity_status": identity,
        "risk_level": risk,
        "risk_reason": reason,
        "claimed_model": claimed_model,
        "confirmed_fake": bool(confirmed_fake),
        "system_fingerprint": system_fingerprint,
        "monitoring_mode": "passive" if client_restricted else "active",
        "trusted_pool": risk == "low" and identity == "behavior_consistent",
    }
