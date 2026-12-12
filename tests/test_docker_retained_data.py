"""Retained-data replacement: provider mount facts, never graph-state emulation."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from control_plane_kit_interpreters.docker.sdk import DockerSdkClient
from test_docker_sdk_client import FakeDockerClient, FakeDockerModule, FakeResource


class RetainedMountInspectionTests(unittest.TestCase):
    def observe(self, mounts, host=None):
        raw = FakeDockerClient()
        resource = FakeResource('incumbent', image='pinned', running=True)
        resource.attrs['Id'] = 'a' * 64
        resource.attrs['Mounts'] = mounts
        if host is not None: resource.attrs['HostConfig'] = host
        raw.containers.resources['incumbent'] = resource
        return DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw)).inspect_container('incumbent')

    def test_complete_volume_mount_facts_preserve_name_destination_and_mode(self):
        observed = self.observe([
            {'Type': 'volume', 'Name': 'data', 'Destination': '/data', 'RW': True},
            {'Type': 'volume', 'Name': 'credential', 'Destination': '/credential', 'RW': False},
        ])
        mounts = getattr(observed, 'volume_mounts', None)
        self.assertIsNotNone(mounts, 'missing bounded actual volume mount evidence')
        self.assertEqual([(m.volume_name, m.target_path, m.read_only) for m in mounts],
                         [('credential', '/credential', True), ('data', '/data', False)])

    def test_predecessor_inspection_tolerates_only_reordering_of_the_same_volumes(self):
        mounts = [
            {"Type": "volume", "Name": "receiver", "Destination": "/config/receiver", "RW": False},
            {"Type": "volume", "Name": "settings", "Destination": "/config/settings", "RW": False},
        ]
        host = {"Mounts": [{"Type": "volume", "Source": m["Name"], "Target": m["Destination"],
                            "ReadOnly": True, "VolumeOptions": {"Subpath": "content"}} for m in mounts]}
        initial = self.observe(mounts, host)
        changed = [dict(mounts[0], RW=True), mounts[1]]
        self.assertNotEqual(initial, self.observe(changed, host))
        self.assertEqual(initial, self.observe(list(reversed(mounts)), host))

    def test_data_root_requires_one_congruent_configured_binding(self):
        observed = [{'Type': 'volume', 'Name': 'data', 'Destination': '/data', 'RW': True}]
        configured = {'Type': 'volume', 'Source': 'data', 'Target': '/data', 'ReadOnly': False}
        for host, root in (
            ({'Binds': ['data:/data:rw']}, True),
            ({'Mounts': [configured]}, True),
            ({'Mounts': [{**configured, 'VolumeOptions': {'Subpath': 'other'}}]}, False),
            ({'Binds': ['other:/data:rw']}, None),
            ({'Binds': ['data:/data:ro']}, None),
            ({'Binds': ['data:/data:rw', 'data:/data:rw']}, None),
            ({'Binds': ['data:/data:rw'], 'Mounts': [configured]}, None),
        ):
            with self.subTest(host=host):
                mount, = self.observe(observed, host).volume_mounts
                self.assertEqual(getattr(mount, 'root_mounted', 'missing'), root)

    def test_malformed_volume_evidence_is_unknown_not_empty(self):
        base = {'Type': 'volume', 'Name': 'data', 'Destination': '/data', 'RW': True}
        for values in (None, {}, [base, base], [{**base, 'RW': 'true'}],
                       [{**base, 'Name': ''}], [{**base, 'Destination': 'relative'}],
                       [base] * 65):
            with self.subTest(values=values):
                observed = self.observe(values)
                self.assertTrue(hasattr(observed, 'volume_mounts'), 'missing actual volume evidence contract')
                self.assertIsNone(observed.volume_mounts)


class RetainedReplacementTests(unittest.TestCase):
    def installed(self):
        from control_plane_kit_core.lifecycle import ResourceLifecycle
        from control_plane_kit_core.products import ProductDescriptorCodec, ProductReference, RetainedDataMount
        from control_plane_kit_core.runtime_authority import RuntimeAuthorityReference
        from control_plane_kit_core.secret_version_grants import request_intent_commitment, secret_material_commitment
        from control_plane_kit_core.secrets import SecretFileDelivery
        from test_docker_selected_secrets import request_for, selected_fixture

        start = request_for(configuration=True)
        grant, = start.secret_resolution_grants
        material, = start.products
        contract = replace(material.product.runtime_contract,
            secret_deliveries=tuple(d for d in material.product.runtime_contract.secret_deliveries if type(d) is SecretFileDelivery),
            retained_data_mounts=(RetainedDataMount('data', '/data'),),
            lifecycle=ResourceLifecycle.owned_with_retained_data('data'))
        product = replace(material.product, runtime_contract=contract)
        material = replace(material, product=product,
            reference=ProductReference.from_document(ProductDescriptorCodec().encode_document(product)))
        start = replace(start, products=(material,), authority_ref=RuntimeAuthorityReference('local-docker'), secret_resolution_grants=())
        start = replace(start, secret_resolution_grants=(replace(grant,
            request_fingerprint=request_intent_commitment(start.descriptor()),
            selection_fingerprint=secret_material_commitment(start.source.workspace_id, material)),))
        raw, sdk, interpreter, events, resolver = selected_fixture(start)
        # Extend the existing provider fixture with Docker's named-volume facts.
        create_volume, create_container = raw.volumes.create, raw.containers.create
        def volume(**kwargs):
            resource = create_volume(**kwargs)
            resource.attrs.update(Name=kwargs['name'], CreatedAt='2026-12-07T00:00:00Z',
                Driver='local', Scope='local', Options=None, Labels=dict(kwargs['labels']))
            return resource
        def container(image, **kwargs):
            resource = create_container(image, **kwargs)
            resource.attrs['HostConfig']['Binds'] = [f"{name}:{mount['bind']}:{mount['mode']}"
                for name, mount in kwargs.get('volumes', {}).items()]
            resource.attrs['Mounts'].extend({'Type': 'volume', 'Name': name,
                'Destination': mount['bind'], 'RW': mount['mode'] == 'rw'}
                for name, mount in kwargs.get('volumes', {}).items())
            return resource
        raw.volumes.create, raw.containers.create = volume, container
        first = interpreter.execute(start)
        self.assertEqual(first.kind.value, 'succeeded', repr(first))
        old = raw.containers.resources[first.evidence['container']]
        data, = [m['Name'] for m in old.attrs['Mounts'] if m['Destination'] == '/data']
        return raw, interpreter, start, old, first.evidence['configuration_installation_receipt'], data, grant

    def successor(self, start, receipt, grant, version):
        from control_plane_kit_core.planning import NodeTarget, ReconcileNode
        from control_plane_kit_core.runtime_effects import ConfigurationPredecessor
        from control_plane_kit_core.secret_version_grants import request_intent_commitment, secret_material_commitment
        previous, = start.products
        desired = replace(previous, secret_selections=tuple(replace(s, version_id=version) for s in previous.secret_selections))
        source = replace(start.source, base_graph_id=start.source.desired_graph_id,
                         desired_graph_id='graph-' + version, plan_id='plan-' + version)
        proof = ConfigurationPredecessor.for_materials(workspace_id=source.workspace_id,
            plan_id=source.plan_id, base_graph_id=source.base_graph_id, desired_graph_id=source.desired_graph_id,
            authority_ref=start.authority_ref, previous=previous, desired=desired,
            previous_instances=start.configuration_instances, desired_instances=start.configuration_instances,
            prior_request_fingerprint=receipt['request_fingerprint'],
            current_realization_fingerprint=receipt['current_realization_fingerprint'])
        request = replace(start, source=source, operation=ReconcileNode(NodeTarget(desired.node_id)),
                          products=(desired,), configuration_predecessor=proof, secret_resolution_grants=())
        grants = tuple(replace(grant, selection=m.secret_selections[0],
            authorization_id='grant-' + m.secret_selections[0].version_id,
            request_fingerprint=request_intent_commitment(request.descriptor()),
            selection_fingerprint=secret_material_commitment(source.workspace_id, m)) for m in (previous, desired))
        return replace(request, secret_resolution_grants=grants)

    def test_rotation_and_restore_keep_exact_retained_volume(self):
        raw, interpreter, start, old, receipt, name, grant = self.installed()
        volume = raw.volumes.resources[name]
        for version in ('version-b', 'version-a'):
            request = self.successor(start, receipt, grant, version)
            result = interpreter.execute(request)
            self.assertEqual(result.kind.value, 'succeeded', repr(result))
            self.assertTrue(old.removed)
            current = raw.containers.resources[result.evidence['container']]
            self.assertIn({'Type': 'volume', 'Name': name, 'Destination': '/data', 'RW': True}, current.attrs['Mounts'])
            self.assertIs(raw.volumes.resources[name], volume)
            start, old, receipt = request, current, result.evidence['configuration_installation_receipt']

    def test_missing_substituted_unexpected_or_wrong_mount_refuses_before_removal(self):
        for fault in ('missing', 'substituted', 'mode', 'path', 'unexpected', 'foreign', 'driver', 'timestamp', 'subpath', 'duplicate-configured', 'lookup-name'):
            with self.subTest(fault=fault):
                raw, interpreter, start, old, receipt, name, grant = self.installed()
                request = self.successor(start, receipt, grant, 'version-b')
                mount, = [m for m in old.attrs['Mounts'] if m['Destination'] == '/data']
                if fault == 'missing': del raw.volumes.resources[name]
                elif fault == 'substituted': mount['Name'] = 'other-volume'
                elif fault == 'mode': mount['RW'] = False
                elif fault == 'path': mount['Destination'] = '/other'
                elif fault == 'unexpected': old.attrs['Mounts'].append({'Type': 'volume', 'Name': 'extra', 'Destination': '/extra', 'RW': True})
                elif fault == 'subpath':
                    old.attrs['HostConfig']['Binds'] = []
                    old.attrs['HostConfig']['Mounts'].append({'Type': 'volume', 'Source': name,
                        'Target': '/data', 'ReadOnly': False, 'VolumeOptions': {'Subpath': 'other'}})
                elif fault == 'duplicate-configured': old.attrs['HostConfig']['Binds'] *= 2
                elif fault == 'lookup-name': raw.volumes.resources[name].attrs['Name'] = 'other'
                elif fault == 'driver': raw.volumes.resources[name].attrs['Driver'] = 'other'
                elif fault == 'timestamp': raw.volumes.resources[name].attrs['CreatedAt'] = 'unknown'
                else: raw.volumes.resources[name].attrs['Labels'] = {'owner': 'other'}
                before = len(raw.volumes.created)
                result = interpreter.execute(request)
                self.assertNotEqual(result.kind.value, 'succeeded')
                self.assertFalse(old.removed)
                self.assertTrue(old.attrs['State']['Running'])
                self.assertEqual(len(raw.volumes.created), before, 'preflight must not provision missing data or stage replacements')

    def test_late_volume_loss_is_not_recreated_and_never_starts_successor(self):
        for phase in ('before-preparation', 'preparation', 'create', 'create-missing'):
            with self.subTest(phase=phase):
                raw, interpreter, start, old, receipt, name, grant = self.installed()
                request = self.successor(start, receipt, grant, 'version-b')
                prepare = type(interpreter)._prepare_node_container
                create = raw.containers.create
                def prepared(*args, **kwargs):
                    if phase == 'before-preparation': del raw.volumes.resources[name]
                    result = prepare(*args, **kwargs)
                    if phase == 'preparation': del raw.volumes.resources[name]
                    return result
                def created(image, **kwargs):
                    result = create(image, **kwargs)
                    if phase == 'create-missing' and kwargs.get('volumes', {}).get(name):
                        del raw.volumes.resources[name]
                    if phase == 'create' and kwargs.get('volumes', {}).get(name):
                        raw.volumes.resources[name].attrs['CreatedAt'] = '2026-12-07T00:00:01Z'
                    return result
                with patch.object(type(interpreter), '_prepare_node_container', prepared), patch.object(raw.containers, 'create', created):
                    result = interpreter.execute(request)
                self.assertNotEqual(result.kind.value, 'succeeded')
                self.assertEqual(sum(v['name'] == name for v in raw.volumes.created), 1, 'missing retained data was recreated')
                if phase in ('before-preparation', 'preparation'): self.assertFalse(old.removed)
                else:
                    self.assertFalse(raw.containers.resources[old.name].started)
                    self.assertEqual(result.kind.value, 'uncertain')
                self.assertNotIn('configuration_installation_receipt', result.evidence)
