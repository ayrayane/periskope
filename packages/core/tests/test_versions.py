from periskope_core.versions import below, fixed_in, major, package, update

LOG4J = [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]},
         {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}]},
         {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.4"}, {"fixed": "2.12.2"}]}]},
         {"package": {"ecosystem": "Maven", "name": "com.guicedee.services:log4j-core"},
          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.2.1.2-jre17"}]}]}]


def test_package_of_a_purl():
    assert package("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar") == ("Maven", "org.apache.logging.log4j:log4j-core")
    assert package("pkg:npm/%40babel/traverse@7.22.0") == ("npm", "@babel/traverse")
    assert package("pkg:pypi/Django_Rest@1.0") == ("PyPI", "django-rest")
    assert package("pkg:deb/debian/openssl@3.0") is None and package(None) is None


def test_version_order():
    assert below("2.14.1", "2.15.0") and below("4.1.84.Final", "4.1.116.Final") and below("2.0-beta9", "2.0")
    assert below("1.0", "1.0.1") and not below("2.0", "2.0.0") and not below("2.0.Final", "2.0") and below("1.0-rc1", "1.0-rc2")


def test_the_fix_on_the_line_in_use():
    name = "org.apache.logging.log4j:log4j-core"
    assert fixed_in(LOG4J, "Maven", name, "2.14.1") == ("fixed", "2.15.0")
    assert fixed_in(LOG4J, "Maven", name, "2.11.0") == ("fixed", "2.12.2")
    assert fixed_in(LOG4J, "Maven", name, "2.15.0") == ("clear", None)          # not affected by this record
    # Affected up to a version, without a word on the fix: not known, which is not « no fix ».
    assert fixed_in(LOG4J, "Maven", "com.guicedee.services:log4j-core", "1.0") == ("unknown", None)
    assert fixed_in(LOG4J, "npm", name, "2.14.1") == ("clear", None)


def record(ecosystem, name, *ranges):
    """An advisory: one range per (introduced, fixed), (introduced, None) without a fix, or (introduced, "<=x") when it says where it ends."""
    end = lambda v: [] if v is None else [{"last_affected": v[2:]}] if v.startswith("<=") else [{"fixed": v}]
    return [{"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": a}, *end(b)]}]} for a, b in ranges]


def test_affected_up_to_a_version():
    """GitHub writes « <= 2.13.2.0 »: the fix is on a later line of the record, or not known. Never « no fix »."""
    jackson = record("Maven", "a:databind", ("0", "<=2.12.6.0"), ("2.13.0", "<=2.13.2.0"))
    assert fixed_in(jackson, "Maven", "a:databind", "2.13.2") == ("unknown", None)
    spring = record("Maven", "a:web", ("6.0.0", "6.0.17"), ("5.3.0", "5.3.32"), ("0", "<=5.2.25.RELEASE"))
    assert fixed_in(spring, "Maven", "a:web", "5.2.25.RELEASE") == ("fixed", "5.3.32")
    assert fixed_in(record("Maven", "a:b", ("1.0", None)), "Maven", "a:b", "1.2") == ("no_fix", None)


def test_the_fix_as_the_project_writes_its_versions():
    runc = record("Go", "github.com/containerd/containerd", ("0", "1.5.13"), ("1.6.0", "1.6.6"))
    assert fixed_in(runc, "Go", "github.com/containerd/containerd", "v1.6.5") == ("fixed", "v1.6.6")   # never 1.5.13, a step back
    guava = record("Maven", "com.google.guava:guava", ("1.0", "32.0.0-android"))
    assert fixed_in(guava, "Maven", "com.google.guava:guava", "31.1-jre") == ("fixed", "32.0.0-jre")
    assert fixed_in(guava, "Maven", "com.google.guava:guava", "31.1-android") == ("fixed", "32.0.0-android")
    # The word a project's releases end with, on the same line only: Spring dropped it with 5.3.
    hibernate = record("Maven", "org.hibernate:hibernate-core", ("5.2.0", "5.3.38"), ("5.4.0", "5.4.24"))
    assert fixed_in(hibernate, "Maven", "org.hibernate:hibernate-core", "5.3.2.Final") == ("fixed", "5.3.38.Final")
    assert fixed_in(hibernate, "Maven", "org.hibernate:hibernate-core", "5.2.1.Final") == ("fixed", "5.3.38")
    assert not below("32.0.0-android", "32.0.0-jre") and update([record("Maven", "g:g", ("0", "32.0.0-jre"))], "Maven", "g:g", "31.1-android") == ("32.0.0-android", None)


def test_the_update_is_a_version_no_advisory_still_covers():
    name = "org.springframework:spring-web"
    one, two, three = (record("Maven", name, *r) for r in ([("0", "6.0.0")], [("5.3.0", "5.3.38"), ("6.0.0", "6.0.23")], [("0", "5.3.34"), ("6.0.0", "6.0.19")]))
    # 5.3.38 today, without leaving 5.x; 6.0.0 would open two of them again, so the major update to plan is 6.0.23.
    assert update([one, two, three], "Maven", name, "5.3.30") == ("5.3.38", "6.0.23")
    assert update([one], "Maven", name, "5.3.30") == ("6.0.0", None) and update([two], "Maven", name, "5.3.30") == ("5.3.38", None)
    assert update([], "Maven", name, "5.3.30") == (None, None) and update([three], "Maven", name, "5.3.34") == (None, None)
    # Log4Shell's own fix (2.15.0) is hit by the next CVE: one update, to the version that closes them all.
    log4j = [record("Maven", "l:core", ("2.13.0", v)) for v in ("2.15.0", "2.16.0", "2.17.0")]
    assert update(log4j, "Maven", "l:core", "2.14.1") == ("2.17.0", None)
    assert major("1.9.2", "2.0.1") and major("v1.2", "v2.0") and not major("2.14.1", "2.17.1") and not major("1.0", None)
