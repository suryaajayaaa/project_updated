def calculate_suspicion(actions):

    suspicion = 20

    scores = {
        "port_scan": 10,
        "failed_login": 8,
        "file_exploration": -5,
        "access_internal_server": 10
    }

    for action in actions:
        suspicion += scores.get(action, 0)

    suspicion = max(0, min(100, suspicion))

    return suspicion


if __name__ == "__main__":

    test_actions = [
        "port_scan",
        "failed_login",
        "file_exploration",
        "access_internal_server"
    ]

    suspicion = calculate_suspicion(test_actions)

    print("Estimated attacker suspicion:", suspicion, "%")