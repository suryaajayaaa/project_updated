def create_decision_log(
    observed_actions,
    suspicion,
    decision,
    reason,
    change,
    consistency
):

    print("\n========== DECISION REPORT ==========")

    print("\nObserved Actions:")

    for action in observed_actions:
        print("-", action)

    print("\nEstimated Suspicion:", suspicion, "%")

    print("Selected Action:", decision)

    print("\nReason:")
    print(reason)

    print("\nChange Made:")
    print(change)

    print("\nConsistency:", consistency)

    print("\n=====================================")