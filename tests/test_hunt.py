import random
from base64 import b32encode

import pytest

from beaconhunter.beacons import find_rhythm, is_time_sync
from beaconhunter.findings import size_in_words, times_in_words
from beaconhunter.hunt import hunt
from beaconhunter.rarity import place
from beaconhunter.trusted import Trusted, clean_place

from .helpers import ATTACKER, DAY, INFECTED, contacts, crowd, lookups, steps, traffic, workday


def only(result):
    assert len(result.findings) == 1, result
    return result.findings[0]


@pytest.mark.parametrize("interval", [60, 300, 3600])
@pytest.mark.parametrize("jitter", [0, 0.2, 0.4])
def test_finds_beacons_with_random_delay(interval, jitter):
    found = only(hunt(traffic(crowd(), contacts(steps(interval, jitter)))))
    assert (found.kind, found.source, found.destination, found.level) == ("beacon", INFECTED, ATTACKER, "high")


@pytest.mark.parametrize("missed", [0.1, 0.3, 0.5])
def test_missed_check_ins_do_not_hide_the_rhythm(missed):
    assert only(hunt(traffic(crowd(), contacts(steps(300, 0.2, missed))))).level == "high"


def test_waiting_times_that_are_almost_random_still_show_as_an_even_pace():
    found = only(hunt(traffic(crowd(), contacts(steps(60, 0.95)))))
    assert found.level == "high"
    assert "same pace all day" in found.reasons[0].text


def test_several_tries_in_a_row_count_as_one_check_in():
    times = [time + extra for time in steps(300, 0.1) for extra in (0, 0.6, 1.2)]
    found = only(hunt(traffic(crowd(), contacts(times))))
    assert 250 < found.interval <= 300
    assert found.contacts == len(times) / 3


def test_slow_and_very_random_beacons_are_a_known_limit():
    """Documented in the README. If this starts to fail, the limit has moved and the README must change."""
    assert not hunt(traffic(crowd(), contacts(steps(3600, 0.95)))).findings


@pytest.mark.parametrize("seed", range(25))
def test_a_person_using_a_site_nobody_else_uses_is_not_reported(seed):
    assert not hunt(traffic(crowd(), contacts(workday(seed)))).findings


def test_too_few_contacts_are_not_reported():
    assert not hunt(traffic(crowd(), contacts(steps(300)[:11]))).findings
    assert only(hunt(traffic(crowd(), contacts(steps(300)[:12])))).level == "medium"  # one hour of a whole day
    assert only(hunt(traffic(contacts(steps(300)[:12])))).level == "high"  # one hour of an hour


def test_a_switched_off_server_is_still_a_beacon():
    found = only(hunt(traffic(crowd(), contacts(steps(300), lambda: 0))))
    assert "switched off" in found.reasons[2].text


def test_a_service_everyone_uses_is_one_line_and_not_an_alert():
    everyone = [contacts(steps(3600, 0.1, seed=host), source=f"10.0.1.{host}", name="update.vendor.com") for host in range(1, 21)]
    result = hunt(traffic(crowd(), *everyone))
    assert not result.findings
    assert [(item.destination, item.computers) for item in result.shared] == [("vendor.com", 20)]


def test_rarity_is_left_out_when_there_is_nobody_to_compare_with():
    found = only(hunt(traffic(contacts(steps(300)))))
    assert found.score == 100
    rarity = found.reasons[1]
    assert (rarity.points, rarity.out_of) == (0, 0) and "too few" in rarity.text


def test_only_traffic_that_leaves_the_company_counts():
    inside = contacts(steps(300), destination="10.0.0.99")
    local = contacts(steps(300), destination="224.0.0.251")
    incoming = contacts(steps(300), source=ATTACKER, destination=INFECTED)
    errors = contacts(steps(300), protocol="icmp", port=3)
    assert not hunt(traffic(crowd(), inside, local, incoming, errors)).findings


def test_a_company_can_name_its_own_public_range():
    own = contacts(steps(300), source="147.32.84.165")
    unknown = hunt(traffic(own))
    assert not unknown.findings and unknown.suggestion == "147.32.0.0/16"
    assert only(hunt(traffic(own), ("147.32.0.0/16",))).source == "147.32.84.165"


def test_addresses_that_zeek_marks_as_inside_are_inside():
    data = traffic(contacts(steps(300), source="2001:db8:1::5"))
    data.local.add("2001:db8:1::5")
    assert only(hunt(data)).source == "2001:db8:1::5"


def test_refused_malware_that_keeps_retrying():
    """The pattern of a real Remcos RAT recording: three tries half a second apart, without an end."""
    times, time = [], 0.0
    while time < 500:
        times += [time, time + 0.5, time + 1.0]
        time += 2.0
    assert only(hunt(traffic(contacts(times, lambda: 0, port=5888)))).kind == "beacon"


def test_clock_checks_are_normal_but_other_data_on_that_port_is_not():
    assert not hunt(traffic(crowd(), contacts(steps(1024), lambda: 48, port=123, protocol="udp"))).findings
    assert only(hunt(traffic(crowd(), contacts(steps(1024), lambda: 77, port=123, protocol="udp"))))
    assert not is_time_sync(contacts([1.0], lambda: 48, port=123))  # TCP


def test_changing_addresses_behind_one_name_is_one_beacon():
    times = steps(300)
    moving = [
        contacts([time], destination=f"203.0.113.{index % 9 + 1}", name="evil.example")[0] for index, time in enumerate(times)
    ]
    found = only(hunt(traffic(crowd(), moving)))
    assert found.destination == "evil.example" and len(found.addresses) == 9


def test_dns_answers_name_the_destination():
    dns = lookups(["evil.example"], answers=[ATTACKER])
    assert only(hunt(traffic(crowd(), contacts(steps(300)), dns=dns))).destination == "evil.example"


def test_long_connections():
    line = contacts([1000.0], duration=8 * 3600, port=4444)
    found = only(hunt(traffic(crowd(), line)))
    assert found.kind == "long" and found.level == "high" and "8 hours" in found.summary
    assert not hunt(traffic(crowd(), contacts([1000.0], duration=3500, port=4444))).findings


def hidden_data(count, seed=1):
    pick = random.Random(seed)
    return [f"{b32encode(pick.randbytes(25)).decode().lower()}.t.evil.example" for _ in range(count)]


def test_data_hidden_in_name_lookups():
    found = only(hunt(traffic(crowd(), dns=lookups(hidden_data(600), kind="TXT"))))
    assert (found.kind, found.destination, found.level, found.techniques) == ("tunnel", "evil.example", "high", ["T1071.004"])


def test_ordinary_names_are_not_a_tunnel():
    words = [
        "mail",
        "shop",
        "news",
        "cdn",
        "images",
        "static",
        "login",
        "api",
        "docs",
        "blog",
        "help",
        "status",
        "store",
        "video",
        "maps",
    ]
    names = [f"{a}-{b}.{c}.company.com" for a in words for b in words[:5] for c in words[:3]]
    assert not hunt(traffic(crowd(), dns=lookups(names))).findings
    assert not hunt(traffic(crowd(), dns=lookups([f"{n}.1.0.10.in-addr.arpa" for n in range(250)], kind="PTR"))).findings


class TestTrusted:
    beacon = contacts(steps(300), name="ctldl.windowsupdate.com")

    def test_trusted_is_listed_and_not_hidden(self):
        result = hunt(traffic(crowd(), self.beacon))
        assert not result.findings and result.trusted[0].trusted == "Windows Update"

    def test_a_borrowed_name_is_not_believed(self):
        dns = lookups(["ctldl.windowsupdate.com"], answers=["198.51.100.77"])
        found = only(hunt(traffic(crowd(), self.beacon, dns=dns)))
        assert "may be faked" in found.warning

    def test_a_confirmed_name_is_believed(self):
        dns = lookups(["ctldl.windowsupdate.com"], answers=["an-alias.example", ATTACKER])
        assert hunt(traffic(crowd(), self.beacon, dns=dns)).trusted

    def test_trust_can_be_limited_to_one_computer(self):
        both = traffic(crowd(), contacts(steps(300)), contacts(steps(300), source="10.0.0.6"))
        result = hunt(both, trusted=[Trusted(ATTACKER, "Backup", INFECTED)])
        assert [item.source for item in result.findings] == ["10.0.0.6"]
        assert [item.source for item in result.trusted] == [INFECTED]

    def test_similar_names_are_not_covered(self):
        fake = contacts(steps(300), name="evilwindowsupdate.com")
        assert only(hunt(traffic(crowd(), fake)))

    @pytest.mark.parametrize("text, place_", [
        (" Example.COM. ", "example.com"), ("203.0.113.7", "203.0.113.7"), ("203.0.113.9/24", "203.0.113.0/24"),
        ("2001:DB8::1", "2001:db8::1"),
    ])  # fmt: skip
    def test_places_are_tidied(self, text, place_):
        assert clean_place(text) == place_

    @pytest.mark.parametrize("text", ["", "com", "0.0.0.0/0", "::/0", "a b.com", "<b>.com", "1.2.3.999", "-", "x" * 300 + ".com"])
    def test_places_that_make_no_sense(self, text):
        with pytest.raises(ValueError):
            clean_place(text)


def test_who_is_behind_a_destination():
    assert place("bn4.wns.windows.com") == "windows.com"
    assert place("shop.example.co.uk") == "example.co.uk"
    assert place("a.cloudfront.net") != place("b.cloudfront.net")  # different customers
    assert place("203.0.113.9") == "203.0.113.0/24"


def test_words():
    assert [times_in_words(value) for value in (1, 4.56, 45, 60, 300, 5400, 86400, 90000)] == [
        "1 second", "4.6 seconds", "45 seconds", "1 minute", "5 minutes", "1.5 hours", "1 day", "25 hours",
    ]  # fmt: skip
    assert size_in_words(230) == "230 bytes" and size_in_words(2_500_000) == "2.5 MB"


def test_rhythm_needs_an_interval():
    assert find_rhythm([0.0] * 50, [1] * 50) is None
    assert find_rhythm([index * 0.11 for index in range(500)], [1] * 500) is None


def test_the_same_input_gives_the_same_result():
    data = traffic(crowd(), contacts(steps(300, 0.3)))
    first, second = hunt(data), hunt(data)
    assert first == second and first.findings[0].id == second.findings[0].id


def test_nothing_gives_nothing():
    result = hunt(traffic())
    assert (result.findings, result.trusted, result.shared) == ([], [], [])
    assert DAY == 86400
