import logging

from rest_framework import serializers as drf_serializers

from pulp_ansible.app.models import AnsibleRepository
from pulp_ansible.app.serializers import AnsibleRepositorySerializer

from .base import BaseTestCase

log = logging.getLogger(__name__)


class TestAnsibleRepositoryNameImmutability(BaseTestCase):
    """AAP-98865: the galaxy plugin patches AnsibleRepositorySerializer so a
    repository name cannot be changed via direct PATCH to the Pulp API,
    matching the read-only contract the UI already enforces after creation."""

    def setUp(self):
        super().setUp()
        self.repository = AnsibleRepository.objects.create(name='immutable_repo')

    def test_rename_rejected(self):
        serializer = AnsibleRepositorySerializer(
            instance=self.repository, data={'name': 'renamed_repo'}, partial=True)
        with self.assertRaises(drf_serializers.ValidationError) as context:  # noqa: PT027
            serializer.is_valid(raise_exception=True)
        self.assertIn('name', context.exception.detail)
        self.assertIn('Name cannot be changed.', str(context.exception.detail['name']))

    def test_same_name_accepted(self):
        serializer = AnsibleRepositorySerializer(
            instance=self.repository, data={'name': 'immutable_repo'}, partial=True)
        self.assertTrue(serializer.is_valid())

    def test_update_without_name_accepted(self):
        serializer = AnsibleRepositorySerializer(
            instance=self.repository,
            data={'description': 'a new description'},
            partial=True)
        self.assertTrue(serializer.is_valid())

    def test_create_with_name_accepted(self):
        serializer = AnsibleRepositorySerializer(data={'name': 'brand_new_repo'})
        self.assertTrue(serializer.is_valid())
