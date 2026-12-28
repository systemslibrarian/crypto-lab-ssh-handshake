def predict(scenario) -> list[str]:
    info = scenario.info()

    server_key = 1     # a new number after every rotation
    sshfp_record = 1   # the key that the DNS record names
    pinned = None      # the key in known_hosts, or None for no entry

    answers = []
    for one in info["events"]:
        if one["event"] == "rotate_host_key":
            server_key += 1
            sshfp_record = server_key  # the operator publishes the new key
        elif one["event"] == "spoof_dns":
            sshfp_record = "attacker"
        elif one["event"] == "remove_pin":
            pinned = None
        else:
            shown = "attacker" if one["network"] == "mitm" else server_key

            if one["network"] == "tampered_signature":
                # The host did not prove that it has the key. No mode allows this.
                answers.append("refused")
            elif pinned is None:
                # First contact: only the mode decides, and in the mode ask the DNS record.
                accept = one["mode"] in ("accept-new", "no") or (one["mode"] == "ask" and shown == sshfp_record)
                if accept:
                    pinned = shown  # this can be the key of the attacker
                answers.append("connected" if accept else "refused")
            elif shown == pinned:
                answers.append("connected")
            else:
                # The key changed. The old pin stays, also in the mode no.
                answers.append("restricted" if one["mode"] == "no" else "refused")
    return answers
