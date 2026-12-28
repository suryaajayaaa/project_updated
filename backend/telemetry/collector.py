def collect_attacker_actions():

    available_actions = {
        "1": "port_scan",
        "2": "failed_login",
        "3": "file_exploration",
        "4": "access_internal_server"
    }

    actions = []

    print("\nSelect attacker actions:")
    print("1. Port Scan")
    print("2. Failed Login")
    print("3. File Exploration")
    print("4. Access Internal Server")
    print("5. Finish")

    while True:

        choice = input("\nEnter your choice: ")

        if choice == "5":
            break

        if choice in available_actions:

            action = available_actions[choice]
            actions.append(action)

            print("Recorded:", action)

        else:

            print("Invalid choice. Try again.")

    print("\nAttacker activity detected:")

    for action in actions:
        print("Attacker action:", action)

    return actions


if __name__ == "__main__":

    collect_attacker_actions()