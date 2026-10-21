# Copyright 2020 Juniper Networks.  All rights reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

from neutron_lib.plugins import directory
from neutron_lib.db import standard_attr
from oslo_log import log as logging

from neutron.api import extensions as neutron_extensions
from neutron.extensions import tagging

LOG = logging.getLogger(__name__)


# Stock _get_resource_info() resolves parent project_id from the neutron DB;
# OpenSDN parents live in VNC -> parent_id=None -> every tag op 500s. Swap in a
# VNC-aware one on the loaded controller.
def _install_contrail_tag_controller(ext_mgr):
    ext = ext_mgr.extensions.get('standard-attr-tag')
    if ext is None:
        return False
    # neutron loads tagging.py as an anonymous module, so the routing
    # controller isn't neutron.extensions.tagging.TaggingController; reach
    # it via the ext.
    controller = type(ext).get_resources.__func__.__globals__.get(
        'TaggingController')
    if controller is None or not hasattr(controller, '_get_resource_info'):
        LOG.warning("contrail-tags: TaggingController not found to patch; "
                    "neutron tag API will not work on OpenSDN")
        return False

    def _get_resource_info(self, context, kwargs, tags=None):
        # Skip the Neutron DB lookup: OpenSDN parents live in VNC.
        # Before https://review.opendev.org/c/openstack/neutron/+/935883
        # (OSSA-2024-005) ResourceInfo is a 5-tuple and callers omit tags.
        # That change, in 2025.1 and in later point releases of older
        # branches, passes tags= and expects obj to be a dict.
        for key in kwargs:
            for parent_type in self.supported_resources:
                if (key == self.supported_resources[parent_type] + '_id' and
                        kwargs[key]):
                    parent_id = kwargs[key]
                    if 'obj' in tagging.ResourceInfo._fields:
                        obj = {
                            'id': parent_id,
                            'project_id': context.project_id,
                            'attributes_to_update': [tagging.TAGS],
                        }
                        if tags is not None:
                            obj[tagging.TAGS] = tags
                        return tagging.ResourceInfo(
                            context.project_id, parent_type, obj)
                    return tagging.ResourceInfo(
                        context.project_id, parent_type, parent_id,
                        None, None)
        return tagging.EMPTY_RESOURCE_INFO

    controller._get_resource_info = _get_resource_info
    LOG.info("contrail-tags: installed VNC-aware TaggingController")
    return True


_patch_state = {'done': False}
_orig_get_instance = (
    neutron_extensions.PluginAwareExtensionManager.get_instance.__func__)


def _get_instance_with_contrail_tags(cls):
    inst = _orig_get_instance(cls)
    if not _patch_state['done']:
        try:
            if _install_contrail_tag_controller(inst):
                _patch_state['done'] = True
        except Exception:
            LOG.exception("contrail-tags: failed to install tag controller")
    return inst


neutron_extensions.PluginAwareExtensionManager.get_instance = classmethod(
    _get_instance_with_contrail_tags)


# Taggable resources
resource_model_map = standard_attr.get_standard_attr_resource_model_map()


class TagPlugin(tagging.TagPluginBase):
    """Implementation of the Neutron Tag Service Plugin."""

    supported_extension_aliases = ['standard-attr-tag']

    __filter_validation_support = True

    @property
    def _core_plugin(self):
        return directory.get_plugin()

    def _tag_list(self, context, parent_id):
        filters = {'parent_id': parent_id}
        # core _list_resource signature is (res_type, context, filters, fields)
        listed = self._core_plugin._list_resource(
            'tags', context, filters, None) or []
        if isinstance(listed, dict):
            listed = listed.get(tagging.TAGS) or []
        return list(listed)

    def get_tags(self, context, parent, parent_id):
        """Get tags for resource.
        # GET /v2.0/networks/{network_id}/tags

        :param context: Request context
        :param parent: Tagged neutron resource
        :param parent_id: Tagged neutron resource id
        :return:
        """
        # 2025.1 TaggingController.update() reads get_tags()['tags'].
        return {tagging.TAGS: self._tag_list(context, parent_id)}

    def get_tag(self, context, parent, parent_id, id):
        """Get tag for resource.
        # GET /v2.0/networks/{network_id}/tags/{tag}
        # id == tag

        :param context: Request context
        :param parent: Tagged neutron resource
        :param parent_id: Tagged neutron resource id
        :param id: Tag id
        :return:
        """
        if id not in self._tag_list(context, parent_id):
            raise tagging.TagNotFound(tag=id)

    def update_tag(self, context, parent, parent_id, id):
        """Add a single tag to a resource, keeping existing ones.
        # PUT /v2.0/networks/{network_id}/tags/{tag}
        # id == tag

        :param context: Request context
        :param parent: Tagged neutron resource
        :param parent_id: Tagged neutron resource id
        :param id: Tag name
        :return:
        """
        # backend CREATE replaces the whole set, so union with current tags
        tags = self._tag_list(context, parent_id)
        if id not in tags:
            tags.append(id)
            self.update_tags(context, parent, parent_id, {'tags': tags})
        return id

    def update_tags(self, context, parent, parent_id, body):
        """Add multiple tags to a resource.
        # PUT /v2.0/networks/{network_id}/tags/
        # body: {"tags": ["aaa", "bbb"]}

        :param context: Request context
        :param parent: Tagged neutron resource
        :param parent_id: Tagged neutron resource id
        :param body: Dict with list of tags
        :return:
        """
        # if list of tags is empty, delete all
        if 'tags' not in body or not body['tags']:
            return self.delete_tags(context, parent, parent_id)

        res_data = {
            'tags': {
                'resource': {'parent_id': parent_id, 'tags': body['tags']}
            }
        }
        return self._core_plugin._create_resource('tags', context, res_data)

    def delete_tag(self, context, parent, parent_id, id):
        """Delete reference to tag from resource.
        # DELETE /v2.0/networks/{network_id}/tags/{tag}

        :param context: Request context
        :param parent: Tagged neutron resource
        :param parent_id: Tagged neutron resource id
        :param id: Tag id
        """
        req_data = {'resource': {'parent_id': parent_id, 'tag': id}}
        self._core_plugin._request_backend(context, req_data,
                                           'tags', 'DELETE')

    def delete_tags(self, context, parent, parent_id):
        """Delete references to all tags from resource.
        # DELETE /v2.0/networks/{network_id}/tags

        :param context:
        :param parent:
        :param parent_id:
        """
        req_data = {'resource': {'parent_id': parent_id}}
        self._core_plugin._request_backend(context, req_data,
                                           'tags', 'DELETEALL')
