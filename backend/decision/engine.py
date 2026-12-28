def choose_action(suspicion):

    if suspicion < 30:
        return "LURE"

    elif suspicion < 50:
        return "EXPAND"

    elif suspicion < 70:
        return "MODIFY"

    elif suspicion < 85:
        return "DELAY"

    else:
        return "REDIRECT"