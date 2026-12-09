"""The SonarQube key of a GitLab project, under each way a SonarQube instance names its projects."""
from periskope_collector.sync import sonar_key

PATHS = ["platform/api", "platform/infra/mobile-app", "solo"]


def test_path_flattens_the_whole_path():
    assert [sonar_key(p, "path") for p in PATHS] == ["platform_api", "platform_infra_mobile-app", "solo"]


def test_name_keeps_the_repository_name():
    assert [sonar_key(p, "name") for p in PATHS] == ["api", "mobile-app", "solo"]
