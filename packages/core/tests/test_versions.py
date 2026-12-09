from periskope_core.versions import below, fixed_in, package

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
    assert fixed_in(LOG4J, "Maven", name, "2.15.0") == ("unknown", None)          # not affected by this record
    assert fixed_in(LOG4J, "Maven", "com.guicedee.services:log4j-core", "1.0") == ("no_fix", None)
    assert fixed_in(LOG4J, "npm", name, "2.14.1") == ("unknown", None)
