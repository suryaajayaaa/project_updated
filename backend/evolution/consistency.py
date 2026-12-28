def check_consistency(world):

    errors = []

    # Original entities that must always exist
    required_nodes = [
        "Alice",
        "Alice_Account",
        "Alice_Credential",
        "Developer_Laptop",
        "Internal_Server",
        "Web_Application",
        "Customer_Database"
    ]

    for node in required_nodes:
        if node not in world:
            errors.append(f"Missing entity: {node}")

    # Original relationships that must always exist
    required_edges = [
        ("Alice", "Alice_Account"),
        ("Alice_Account", "Alice_Credential"),
        ("Alice_Account", "Developer_Laptop"),
        ("Developer_Laptop", "Internal_Server"),
        ("Internal_Server", "Web_Application"),
        ("Web_Application", "Customer_Database")
    ]

    for source, target in required_edges:
        if not world.has_edge(source, target):
            errors.append(
                f"Missing relationship: {source} -> {target}"
            )

    # Check LURE
    if "Fake_Confidential_Document" in world:
        if world.nodes["Fake_Confidential_Document"]["type"] != "document":
            errors.append("Fake_Confidential_Document has incorrect type")

    # Check DELAY
    if "Fake_Authentication_Server" in world:
        if world.nodes["Fake_Authentication_Server"]["type"] != "host":
            errors.append("Fake_Authentication_Server has incorrect type")

    # Check REDIRECT
    if "Fake_Internal_Server" in world:
        if not world.has_edge(
            "Internal_Server",
            "Fake_Internal_Server"
        ):
            errors.append(
                "Fake_Internal_Server has no redirect relationship"
            )

    # Check EXPAND
    if "Fake_File_Server" in world:
        if not world.has_edge(
            "Internal_Server",
            "Fake_File_Server"
        ):
            errors.append(
                "Fake_File_Server has no connection to Internal_Server"
            )

    # Check MODIFY
    if "Modified_Service" in world:
        if not world.has_edge(
            "Internal_Server",
            "Modified_Service"
        ):
            errors.append(
                "Modified_Service has no connection to Internal_Server"
            )
    # No entity may be disconnected
    for node in world.nodes:
        if world.degree(node) == 0:
            errors.append(f"Disconnected entity: {node}")
    # Final result
    if len(errors) == 0:
        return True, ["Consistency check passed"]

    return False, errors
