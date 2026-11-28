"""Finite witness bookkeeping laws; no Docker engine access in package tests."""
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest

from docker.errors import NotFound
from live_docker_configuration import ConfigurationFixtureResources, LABEL


class Resource:
    def __init__(self, manager, identity, attrs):
        self.manager, self.id, self.name, self.attrs = manager, identity, identity, attrs
        self.fail_remove = False
        self.retain = False
        manager.values[identity] = self

    def reload(self):
        return None

    def remove(self, **_kwargs):
        self.manager.removals.append(self.id)
        self.manager.events.append(self.id)
        if self.fail_remove:
            raise RuntimeError("fixture removal failed")
        if not self.retain:
            del self.manager.values[self.id]


class Manager:
    def __init__(self, events):
        self.values, self.removals = {}, []
        self.events = events

    def get(self, identity):
        if identity not in self.values:
            raise NotFound("absent")
        return self.values[identity]

    def list(self, *, all, filters):
        return [resource for resource in self.values.values()
            if any(mount.get("Name") == filters["volume"] for mount in resource.attrs.get("Mounts", []))]


class ConfigurationFixtureCleanupTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.client = SimpleNamespace(volumes=Manager(self.events), containers=Manager(self.events), networks=Manager(self.events))
        self.resources = ConfigurationFixtureResources(self.client, "run-a", "reader-image", "helper-image")

    def volume(self, name="volume-a", owner="run-a"):
        return self.resources.create("volume", name,
            lambda: Resource(self.client.volumes, name, {"Labels": {LABEL: owner}}))

    def helper(self, *, image="helper-image", volume="volume-a"):
        return self.resources.create("helper", "volume-a",
            lambda: Resource(self.client.containers, "helper-id", {"Image": image,
                "Mounts": [{"Type": "volume", "Name": volume, "Destination": "/artifact", "RW": True}]}),
            volume="volume-a", readonly=False)

    def hold(self):
        with redirect_stdout(StringIO()) as output, self.assertRaises(RuntimeError):
            self.resources.cleanup()
        self.assertIn('"configuration_mounts": "HOLD"', output.getvalue())

    def test_unacknowledged_second_create_cleans_prior_volume_but_retains_uncertainty(self):
        self.volume()
        calls = []

        def uncertain_create():
            calls.append(True)
            raise TimeoutError("no acknowledgement")

        with self.assertRaises(RuntimeError):
            self.resources.create("volume", "volume-b", uncertain_create)
        self.hold()
        self.assertEqual(calls, [True])
        self.assertEqual(self.client.volumes.values, {})
        self.assertEqual(self.resources.uncertain, [{"kind": "volume", "coordinate": "volume-b"}])

    def test_returned_reader_id_is_recorded_before_subsequent_readback(self):
        reader = Resource(self.client.containers, "reader-id", {
            "Image": "reader-image", "Config": {"Labels": {LABEL: "run-a"}}})
        self.assertEqual(self.resources.create("reader", "logical-name", lambda: reader.id), "reader-id")
        self.assertEqual(self.resources.entries, [("reader", "reader-id", None, None)])
        self.resources.cleanup()
        self.assertEqual(self.client.containers.values, {})

    def test_pair_cleanup_requires_the_exact_reader_image_for_each_acknowledged_id(self):
        self.client.images = Manager(self.events)
        prefix = "docker.io/library/python@sha256:"
        prior, desired = prefix + "a" * 64, prefix + "b" * 64
        selected = Resource(self.client.images, "image-b", {"RepoDigests": [desired]})
        self.client.images.values[desired] = selected
        reader = Resource(self.client.containers, "reader-b", {
            "Image": "image-b", "Config": {"Labels": {LABEL: "run-a"}}})
        self.resources.create("reader", "logical", lambda: reader.id, reader_selection=(desired, "image-b"))
        selected.attrs["RepoDigests"] = [prior]
        self.hold()
        self.assertEqual(self.client.containers.removals, [])
        selected.attrs["RepoDigests"] = [desired]
        reader.attrs["Image"] = "image-a"
        self.hold()
        self.assertEqual(self.client.containers.removals, [])
        reader.attrs["Image"] = "image-b"
        self.resources.cleanup()
        self.assertEqual(self.client.containers.removals, ["reader-b"])

    def test_foreign_label_or_helper_image_or_binding_never_authorizes_deletion(self):
        self.volume(owner="foreign")
        self.helper(volume="foreign-volume")
        self.hold()
        self.assertEqual(self.client.volumes.removals, [])
        self.assertEqual(self.client.containers.removals, [])
        self.client.containers.values["helper-id"].attrs["Mounts"][0]["Name"] = "volume-a"
        self.client.containers.values["helper-id"].attrs["Image"] = "foreign-image"
        self.hold()
        self.assertEqual(self.client.containers.removals, [])

    def test_remaining_owned_helpers_are_removed_before_volumes_and_absence_is_required(self):
        self.volume()
        helper = self.helper()
        helper.retain = True
        self.hold()
        self.assertEqual(self.client.containers.removals, ["helper-id"])
        self.assertIn("helper-id", self.client.containers.values)
        self.assertIn("volume-a", self.client.volumes.values)
        self.assertEqual(self.client.volumes.removals, [])

    def test_failed_helper_removal_does_not_skip_other_owned_cleanup(self):
        self.volume()
        self.helper().fail_remove = True
        self.hold()
        self.assertIn("volume-a", self.client.volumes.values)
        self.assertEqual(self.client.volumes.removals, [])
        self.assertIn("helper-id", self.client.containers.values)

    def test_unrecorded_attachment_prevents_owned_volume_deletion(self):
        self.volume()
        Resource(self.client.containers, "foreign-container", {
            "Mounts": [{"Type": "volume", "Name": "volume-a"}]})
        self.hold()
        self.assertEqual(self.client.volumes.removals, [])
        self.assertEqual(self.client.containers.removals, [])

    def test_attached_network_is_retained(self):
        self.resources.create("network", "network-a", lambda: Resource(self.client.networks,
            "network-a", {"Labels": {LABEL: "run-a"}, "Containers": {"foreign": {}}}))
        self.hold()
        self.assertEqual(self.client.networks.removals, [])

    def test_already_absent_resources_and_owned_helper_fallback_are_accepted(self):
        self.volume()
        self.helper()
        self.resources.create("reader", "reader-name", lambda: Resource(self.client.containers,
            "reader-id", {"Image": "reader-image", "Config": {"Labels": {LABEL: "run-a"}}}))
        self.resources.cleanup()
        self.resources.cleanup()
        self.assertEqual(self.events, ["reader-id", "helper-id", "volume-a"])
        self.assertEqual(self.client.volumes.values, {})
        self.assertEqual(self.client.containers.values, {})

    def test_network_acknowledgement_is_recorded_and_deleted_after_exact_volume(self):
        labels = {LABEL: "run-a", "org.openj92.cpk.workspace": "isolated-workspace"}
        resource = self.resources.create("network", "network-name",
            lambda: Resource(self.client.networks, "network-id", {"Labels": labels}), labels=labels)
        self.assertEqual(resource.id, "network-id")
        self.assertIn(("network", "network-id", None, None), self.resources.entries)
        self.volume()
        self.resources.cleanup()
        self.assertEqual(self.events, ["volume-a", "network-id"])
        self.assertEqual(self.client.networks.values, {})

    def test_full_expected_labels_and_immutable_id_are_required_before_deletion(self):
        labels = {LABEL: "run-a", "org.openj92.cpk.workspace": "isolated-workspace"}
        resource = self.resources.create("network", "network-name",
            lambda: Resource(self.client.networks, "network-id", {"Labels": dict(labels)}), labels=labels)
        resource.attrs["Labels"]["org.openj92.cpk.workspace"] = "other"
        self.hold()
        self.assertEqual(self.client.networks.removals, [])
        resource.attrs["Labels"] = labels
        resource.id = "other-id"
        self.hold()
        self.assertEqual(self.client.networks.removals, [])

    def test_alternate_existing_workspace_label_keeps_exact_owner_and_default_unchanged(self):
        self.assertEqual(self.resources.ownership_label, LABEL)
        key = "org.openj92.cpk.workspace"
        for actual_owner in ("run-a", "foreign", None):
            with self.subTest(actual_owner=actual_owner):
                events = []
                manager = Manager(events)
                client = SimpleNamespace(volumes=manager, containers=Manager(events), networks=Manager(events))
                resources = ConfigurationFixtureResources(client, "run-a", "reader-image", "helper-image",
                    ownership_label=key)
                # A familiar old fixture marker cannot substitute for the selected owner key.
                labels = {LABEL: "run-a", "allocation": "exact"}
                if actual_owner is not None:
                    labels[key] = actual_owner
                resources.create("volume", "volume-a", lambda: Resource(manager, "volume-a", {"Labels": labels}),
                    labels={key: "run-a", "allocation": "exact"})
                if actual_owner == "run-a":
                    resources.cleanup()
                    self.assertEqual(manager.removals, ["volume-a"])
                else:
                    with redirect_stdout(StringIO()), self.assertRaises(RuntimeError):
                        resources.cleanup()
                    self.assertEqual(manager.removals, [])
