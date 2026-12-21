import re

from urllib.parse import urlparse

from rest_framework import serializers
from drf_spectacular.utils import extend_schema_field
from django.core import exceptions
from django.db import transaction
from django.utils.translation import gettext_lazy as _

from pulpcore.plugin import serializers as core_serializers

from pulp_container.app import models as container_models
from pulp_container.app import serializers as container_serializers

from ansible_base.lib.serializers.mixins import CleanTextMixin
from ansible_base.lib.utils.validation import DEFAULT_NAME_FIELDS

from galaxy_ng.app import models
from galaxy_ng.app.api import utils

namespace_fields = ("name", "my_permissions", "owners")

VALID_REMOTE_REGEX = r"^[A-Za-z0-9._-]*(/[A-Za-z0-9._-]*)?$"

# AAP-98865: scheme-less registry URLs (e.g. "registry.redhat.io",
# "localhost:5001") are a long-standing, supported input format for the
# registries endpoint (the ansible.hub collection modules and galaxykit both
# send them), so they remain accepted as-is. Values carrying an explicit
# scheme must be http(s); everything else -- junk strings, javascript:/data:
# URIs, traversal or HTML payloads -- is rejected. file:// is rejected as
# well: container registries speak http(s), and pulpcore's import-path
# allowlisting is unrelated to this endpoint.
VALID_BARE_HOST_URL_REGEX = r"[A-Za-z0-9][A-Za-z0-9._-]*(:\d+)?(/\S*)?"
BLOCKED_URL_SCHEMES = frozenset(("javascript", "data", "vbscript", "file", "about"))


class ContainerRemoteSerializer(
    CleanTextMixin,
    container_serializers.ContainerRemoteSerializer,
):
    # Despite Meta's read_only declarations below, `name` is inherited as a writable
    # declared field from pulp_container's base serializer (Meta.read_only_fields /
    # extra_kwargs only affect fields DRF auto-builds, not already-declared ones), so
    # it IS validated here. validate_name() below permits one '/' (e.g. "org/image"),
    # which Tier 1's allowlist rejects outright -- demote `name` to Tier 2 so the
    # mixin doesn't conflict with the existing, already-strict character validator.
    name_fields = DEFAULT_NAME_FIELDS - {'name'}

    id = serializers.UUIDField(source='pulp_id', required=False, read_only=True)
    created_at = serializers.DateTimeField(source='pulp_created', read_only=True, required=False)
    updated_at = serializers.DateTimeField(
        source='pulp_last_updated', read_only=True, required=False)
    registry = serializers.CharField(source="registry.registry.pk")
    last_sync_task = utils.RemoteSyncTaskField(source="*")

    class Meta:
        read_only_fields = (
            "created_at",
            "updated_at",
            "name"
        )

        model = container_models.ContainerRemote
        extra_kwargs = {
            'name': {'read_only': True},
            'client_key': {'write_only': True},
        }

        fields = [
            "id",
            "pulp_href",
            "name",
            "upstream_name",
            "registry",
            "last_sync_task",
            "created_at",
            "updated_at",
            "include_foreign_layers",
            "include_tags",
            "exclude_tags"
        ]

    def validate_registry(self, value):
        try:
            registry = models.ContainerRegistryRemote.objects.get(pk=value)
            return registry
        except exceptions.ObjectDoesNotExist:
            raise serializers.ValidationError(_("Selected registry does not exist."))

    # pulp container doesn't validate container names and I don't know what is considered a
    # valid name.This is a stopgap solution to make sure that at the very least, users
    # don't create names that breakthe galaxy_ng registry
    def validate_name(self, value):
        r = re.compile(VALID_REMOTE_REGEX)
        if not r.match(value):
            raise serializers.ValidationError(
                _('Container names can only contain alphanumeric numbers, '
                    '".", "_", "-" and a up to one "/".'))
        return value

    @transaction.atomic
    def update(self, instance, validated_data):

        registry = validated_data['registry']['registry']['pk']
        del validated_data['registry']

        # Ensure connection exists between remote and registry
        models.container.ContainerRegistryRepos.objects.get_or_create(
            repository_remote=instance,
            defaults={'registry': registry, 'repository_remote': instance}
        )

        if (instance.name != validated_data['name']):
            raise serializers.ValidationError(detail={
                "name": _("Name cannot be changed.")
            })

        instance.registry.registry = registry
        instance.registry.save()
        validated_data = {**registry.get_connection_fields(), **validated_data}
        return super().update(instance, validated_data)

    @transaction.atomic
    def create(self, validated_data):
        registry = validated_data['registry']['registry']['pk']
        del validated_data['registry']

        validated_data = {**registry.get_connection_fields(), **validated_data}

        # Exclude source tags by default since they don't provide much value to customers and
        # can cause network issues when syncing.
        validated_data["exclude_tags"] = validated_data.get("exclude_tags", [])
        if "*-source" not in validated_data["exclude_tags"]:
            validated_data["exclude_tags"].append("*-source")

        request = self.context['request']

        # Create the remote instances using data from the registry

        remote = super().create(validated_data)
        remote_href = container_serializers.ContainerRemoteSerializer(
            remote, context={"request": request}).data['pulp_href']

        # Create the container repository with the new remote
        repo_serializer = container_serializers.ContainerRepositorySerializer(
            data={"name": remote.name, "remote": remote_href}, context={"request": request}
        )
        repo_serializer.is_valid(raise_exception=True)
        repository = repo_serializer.create(repo_serializer.validated_data)
        repo_href = container_serializers.ContainerRepositorySerializer(
            repository, context={"request": request}
        ).data["pulp_href"]

        # Create the container distribution with the new repository
        dist_serializer = container_serializers.ContainerDistributionSerializer(
            data={
                "base_path": remote.name,
                "name": remote.name,
                "repository": repo_href,
                "private": True,
            }
        )
        dist_serializer.is_valid(raise_exception=True)
        dist_serializer.create(dist_serializer.validated_data)

        # Bind the new remote to the registry object.
        models.ContainerRegistryRepos.objects.create(registry=registry, repository_remote=remote)

        return remote


class ContainerRegistryRemoteSerializer(
    CleanTextMixin,
    core_serializers.RemoteSerializer,
):
    # Credentials/certs aren't rendered anywhere and carry no XSS risk; excluding
    # them avoids false positives on PEM/base64 content unrelated to free text.
    excluded_fields = frozenset({
        'password', 'proxy_password', 'client_key', 'client_cert', 'ca_cert',
    })
    # `username` authenticates against a third-party registry, not a Hub account, so
    # Tier 1's strict resource-name charset is too narrow for arbitrary external
    # usernames (e.g. `user+test@example.com`). Route it through Tier 2 instead.
    # `name` is demoted to Tier 2 for the same reason as in ContainerRemoteSerializer
    # above: it is inherited as a writable declared field from pulpcore's
    # RemoteSerializer, and validate_name() below is the authoritative character
    # check -- it permits one '/' (e.g. "org/registry") which Tier 1 rejects outright
    # (AAP-98865).
    name_fields = DEFAULT_NAME_FIELDS - {'name', 'username'}

    id = serializers.UUIDField(source='pk', required=False)
    created_at = serializers.DateTimeField(source='pulp_created', required=False)
    updated_at = serializers.DateTimeField(source='pulp_last_updated', required=False)
    last_sync_task = utils.RemoteSyncTaskField(source="*")
    write_only_fields = serializers.SerializerMethodField()
    is_indexable = serializers.SerializerMethodField()

    class Meta:
        model = models.ContainerRegistryRemote
        fields = [
            "id",
            "pulp_href",
            "name",
            "url",
            "policy",
            "created_at",
            "updated_at",
            "username",
            "password",
            "tls_validation",
            "client_key",
            "client_cert",
            "ca_cert",
            "last_sync_task",
            "download_concurrency",
            "proxy_url",
            "proxy_username",
            "proxy_password",
            "write_only_fields",
            "rate_limit",
            "is_indexable"
        ]
        extra_kwargs = {
            'name': {'read_only': True},
            'client_key': {'write_only': True},
        }

    # AAP-98865: pulpcore's RemoteSerializer declares `url` as a plain CharField and
    # its validate_url() only rejects embedded credentials and non-allowlisted
    # file:// paths. Without validation here, arbitrary non-URL strings (e.g.
    # "javascript:alert(1)") submitted via direct API requests bypass UI validation
    # and are persisted and rendered back to users. See VALID_BARE_HOST_URL_REGEX
    # above for the scheme-less values that stay accepted for backward compat.
    def _validate_http_url(self, value, message):
        parsed_url = urlparse(value)
        if parsed_url.scheme in ("http", "https"):
            if not parsed_url.netloc:
                raise serializers.ValidationError(message)
            return value
        if parsed_url.scheme not in BLOCKED_URL_SCHEMES and re.fullmatch(
            VALID_BARE_HOST_URL_REGEX, value
        ):
            return value
        raise serializers.ValidationError(message)

    def validate_url(self, value):
        value = super().validate_url(value)
        return self._validate_http_url(value, _("Enter a valid http:// or https:// URL."))

    # AAP-98865: same restrictions as validate_url() for the optional proxy.
    def validate_proxy_url(self, value):
        if not value:
            return value
        value = super().validate_proxy_url(value)
        return self._validate_http_url(
            value, _("Enter a valid http:// or https:// proxy URL.")
        )

    # AAP-98865: `name` is inherited as a writable declared field from pulpcore's
    # RemoteSerializer (Meta.extra_kwargs read-only declarations only affect fields
    # DRF auto-builds, not already-declared ones), so UI restrictions can be
    # bypassed via direct API requests. Reject anything outside the safe remote
    # name character set so hostile values (e.g. "><img src/onerror=...>) are
    # never persisted.
    def validate_name(self, value):
        r = re.compile(VALID_REMOTE_REGEX)
        if not r.match(value):
            raise serializers.ValidationError(
                _('Registry names can only contain alphanumeric characters, '
                  '".", "_", "-" and up to one "/".'))
        return value

    @extend_schema_field(serializers.ListField)
    def get_write_only_fields(self, obj):
        return utils.get_write_only_fields(self, obj)

    def get_is_indexable(self, obj) -> bool:
        return bool(obj.get_registry_backend())
