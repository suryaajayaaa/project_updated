from graph.world import create_world
from telemetry.collector import collect_attacker_actions
from belief.suspicion import calculate_suspicion
from decision.engine import choose_action
from evolution.transformer import apply_decision
from evolution.consistency import check_consistency


def test_world():

    world = create_world()

    assert world.number_of_nodes() == 7
    assert world.number_of_edges() == 6

    print("✓ World test passed")


def test_suspicion():

    actions = [
        "port_scan",
        "failed_login"
    ]

    suspicion = calculate_suspicion(actions)

    assert suspicion == 38

    print("✓ Suspicion test passed")


def test_decisions():

    assert choose_action(20) == "LURE"
    assert choose_action(40) == "EXPAND"
    assert choose_action(60) == "MODIFY"
    assert choose_action(75) == "DELAY"
    assert choose_action(90) == "REDIRECT"

    print("✓ Decision test passed")


def test_transformations():

    decisions = [
        "LURE",
        "DELAY",
        "REDIRECT",
        "EXPAND",
        "MODIFY"
    ]

    for decision in decisions:

        world = create_world()

        apply_decision(world, decision)

        valid, errors = check_consistency(world)

        assert valid, errors

    print("✓ Transformation test passed")


def test_complete_system():

    world = create_world()

    actions = [
        "port_scan",
        "failed_login",
        "access_internal_server"
    ]

    suspicion = calculate_suspicion(actions)

    decision = choose_action(suspicion)

    apply_decision(world, decision)

    valid, errors = check_consistency(world)

    assert valid, errors

    print("✓ Complete system test passed")


if __name__ == "__main__":

    print("\n========== SYSTEM TESTS ==========\n")

    test_world()
    test_suspicion()
    test_decisions()
    test_transformations()
    test_complete_system()

    print("\n========== ALL TESTS PASSED ==========\n")
