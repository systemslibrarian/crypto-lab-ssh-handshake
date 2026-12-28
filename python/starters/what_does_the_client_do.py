def predict(scenario) -> list[str]:
    info = scenario.info()

    answers = []
    for one in info["events"]:
        if one["event"] != "connect":
            print("Then:", one["event"])
            # TODO: does this event change something that you must remember?
            continue

        print(one["connection"], "with the mode", one["mode"], "on a network that is", one["network"])
        # TODO: which host key does the client see? What does its known_hosts file say?
        # Choose "connected", "restricted" or "refused".
        # For now this says that every connection is refused.
        answers.append("refused")

    # One answer for each connection, in this order.
    return answers
