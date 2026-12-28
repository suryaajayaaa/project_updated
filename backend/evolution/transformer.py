def apply_decision(world, decision):

    if decision == "LURE":

        world.add_node(
            "Fake_Confidential_Document",
            type="document"
        )
        world.add_edge(
            "Internal_Server",
            "Fake_Confidential_Document",
            relationship="stores"
        )
        change = "Added Fake_Confidential_Document"

        print("LURE action applied.")
        print("Added: Fake_Confidential_Document")


    elif decision == "DELAY":

        world.add_node(
            "Fake_Authentication_Server",
            type="host"
        )
        world.add_edge(
            "Developer_Laptop",
            "Fake_Authentication_Server",
            relationship="authenticates_via"
        )
        change = "Added Fake_Authentication_Server"

        print("DELAY action applied.")
        print("Added: Fake_Authentication_Server")


    elif decision == "REDIRECT":

        world.add_node(
            "Fake_Internal_Server",
            type="host"
        )

        world.add_edge(
            "Internal_Server",
            "Fake_Internal_Server",
            relationship="redirects_to"
        )

        change = (
            "Added Fake_Internal_Server "
            "and connected it using redirects_to"
        )

        print("REDIRECT action applied.")
        print("Added: Fake_Internal_Server")


    elif decision == "EXPAND":

        world.add_node(
            "Fake_File_Server",
            type="host"
        )

        world.add_edge(
            "Internal_Server",
            "Fake_File_Server",
            relationship="connects_to"
        )

        change = (
            "Added Fake_File_Server "
            "and connected it to Internal_Server"
        )

        print("EXPAND action applied.")
        print("Added: Fake_File_Server")


    elif decision == "MODIFY":

        world.add_node(
            "Modified_Service",
            type="service"
        )

        world.add_edge(
            "Internal_Server",
            "Modified_Service",
            relationship="runs"
        )

        change = (
            "Added Modified_Service "
            "and connected it to Internal_Server"
        )

        print("MODIFY action applied.")
        print("Added: Modified_Service")


    else:

        change = "No change made"

        print("Unknown deception action.")


    return change
