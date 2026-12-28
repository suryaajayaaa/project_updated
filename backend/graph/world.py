import networkx as nx


def create_world():

    world = nx.DiGraph()

    # Employees
    world.add_node("Alice", type="employee")

    # Account and credential
    world.add_node("Alice_Account", type="account")
    world.add_node("Alice_Credential", type="credential")

    # Hosts
    world.add_node("Developer_Laptop", type="host")
    world.add_node("Internal_Server", type="host")

    # Application and database
    world.add_node("Web_Application", type="application")
    world.add_node("Customer_Database", type="database")

    # Relationships
    world.add_edge(
        "Alice",
        "Alice_Account",
        relationship="owns"
    )

    world.add_edge(
        "Alice_Account",
        "Alice_Credential",
        relationship="uses"
    )

    world.add_edge(
        "Alice_Account",
        "Developer_Laptop",
        relationship="accesses"
    )

    world.add_edge(
        "Developer_Laptop",
        "Internal_Server",
        relationship="connects_to"
    )

    world.add_edge(
        "Internal_Server",
        "Web_Application",
        relationship="hosts"
    )

    world.add_edge(
        "Web_Application",
        "Customer_Database",
        relationship="connects_to"
    )

    return world


if __name__ == "__main__":

    world = create_world()

    print("Deception World created!")
    print("Entities:", world.number_of_nodes())
    print("Relationships:", world.number_of_edges())

    print("\nWorld relationships:")

    for source, target, data in world.edges(data=True):

        print(
            f"{source} --[{data['relationship']}]--> {target}"
        )