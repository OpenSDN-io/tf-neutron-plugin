# Copyright 2017 Juniper Networks.  All rights reserved.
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
from urllib.parse import urlparse

from keystoneauth1 import loading as ks_loading
from oslo_config import cfg
import requests
from vnc_api.vnc_api import VncApi

from neutron_plugin_contrail.common import constants
from neutron_plugin_contrail.common import exceptions as c_exc

try:
    from neutron.openstack.common import log as logging
except ImportError:
    from oslo_log import log as logging

LOG = logging.getLogger(__name__)

vnc_opts = [
    cfg.StrOpt('api_server_ip',
               default=constants.VNC_API_DEFAULT_HOST,
               help='IP address to connect to VNC API'),
    cfg.IntOpt('api_server_port',
               default=constants.VNC_API_DEFAULT_PORT,
               help='Port to connect to VNC API'),
    cfg.StrOpt('api_server_base_url',
               default=constants.VNC_API_DEFAULT_BASE_URL,
               help='URL path to request VNC API'),
    cfg.DictOpt('contrail_extensions',
                default={'contrail': None,
                         'service-interface': None,
                         'vf-binding': None},
                help='Enable Contrail extensions (default: %(default)s)'),
    cfg.BoolOpt('use_ssl',
                default=constants.VNC_API_DEFAULT_USE_SSL,
                help='Use SSL to connect with VNC API'),
    cfg.BoolOpt('insecure',
                default=constants.VNC_API_DEFAULT_INSECURE,
                help='Insecurely connect to VNC API'),
    cfg.StrOpt('certfile',
               help='Certificate file path to connect securely to VNC API'),
    cfg.StrOpt('keyfile',
               help='Key file path to connect securely to  VNC API'),
    cfg.StrOpt('cafile',
               help='CA file path to connect securely to VNC API'),
    cfg.StrOpt('auth_token_url',
               help='Full URL path to request Keystone tokens. This should '
                    'not be use and determined from keystone_authtoken '
                    'configuration section.'),
    cfg.IntOpt('timeout',
               default=constants.VNC_API_DEFAULT_TIMEOUT,
               help='VNC API Server request timeout in seconds'),
    cfg.IntOpt('connection_timeout',
               default=constants.VNC_API_DEFAULT_CONN_TIMEOUT,
               help='VNC API Server connection timeout in seconds'),
]

vrouter_opts = [
    cfg.StrOpt('vhostuser_sockets_dir',
               default='/var/run/vrouter',
               help='Path to dir where vhostuser socket are placed'),
]

vnc_extra_opts = [
    cfg.BoolOpt('apply_subnet_host_routes',
                default=False,
                help="Apply Neutron subnet host routes to Contrail virtual "
                     "network with a route table"),
]


class RoundRobinApiServers(object):
    def __init__(self):
        self.api_servers = cfg.CONF.APISERVER.api_server_ip.split()
        self.index = -1

    def get(self, api_servers):
        # use the next host in the list
        self.index += 1
        if self.index >= len(api_servers):
            # reuse the first host from the list
            self.index = 0
        return api_servers[self.index]

    def len(self):
        return len(self.api_servers)


def register_vnc_api_options():
    """Register Contrail Neutron core plugin configuration flags"""
    cfg.CONF.register_opts(vnc_opts, 'APISERVER')
    cfg.CONF.register_opts(vrouter_opts, 'VROUTER')


def register_vnc_api_extra_options():
    """Register extra Contrail Neutron core plugin configuration flags"""
    cfg.CONF.register_opts(vnc_extra_opts, 'APISERVER')


def vnc_api_is_authenticated(api_server_ips):
    """ Determines if the VNC API needs credentials

    :returns: True if credentials are needed, False otherwise
    """
    for api_server_ip in api_server_ips:
        url = "%s://%s:%s/aaa-mode" % (
            'https' if cfg.CONF.APISERVER.use_ssl else 'http',
            api_server_ip,
            cfg.CONF.APISERVER.api_server_port
        )

        try:
            verify = False
            if not cfg.CONF.APISERVER.get('insecure', False):
                ca = cfg.CONF.APISERVER.get('cafile', False)
                verify = ca if ca is not None else False
            response = requests.get(
                url,
                timeout=(cfg.CONF.APISERVER.connection_timeout,
                         cfg.CONF.APISERVER.timeout),
                verify=verify)
        except requests.exceptions.RequestException as e:
            LOG.warning("Failed connecting to API server: url=%s verify=%s err=%s"
                        % (url, verify, e))
            continue

        if response.status_code == requests.codes.ok:
            return False
        elif response.status_code == requests.codes.unauthorized:
            return True
    else:
        raise Exception('Unable to verify that vnc_api is authenticated. '
                        'All API server instances are unavailable. '
                        'API server addresses: {}'.format(str(api_server_ips)))


def _get_keystone_token_url(auth_url):
    """Return the token endpoint matching a Keystone authentication URL."""
    auth_url = auth_url.rstrip('/')
    path = urlparse(auth_url).path.rstrip('/')

    if path.endswith('/v2.0'):
        return '%s/tokens' % auth_url
    if path.endswith('/v3/auth/tokens'):
        return auth_url
    if path.endswith('/v3'):
        return '%s/auth/tokens' % auth_url
    return '%s/v3/auth/tokens' % auth_url


def get_keystone_auth_info(keystone_config=None, modern=None):
    keystone_config = keystone_config or cfg.CONF.keystone_authtoken
    if modern is None:
        modern = bool(getattr(keystone_config, 'auth_type', None))

    if not modern:
        return (
            getattr(keystone_config, 'admin_user', None),
            getattr(keystone_config, 'admin_password', None),
            getattr(keystone_config, 'admin_tenant_name', None),
            'default',
        )

    user_domain = getattr(keystone_config, 'user_domain_name', None) or 'Default'
    project_domain = (getattr(keystone_config, 'project_domain_name', None) or
                      'Default')
    if user_domain != project_domain:
        raise cfg.ConfigFileValueError(
            'VncApi requires user_domain_name and project_domain_name to match')
    return (
        getattr(keystone_config, 'username', None),
        getattr(keystone_config, 'password', None),
        getattr(keystone_config, 'project_name', None),
        project_domain,
    )


def _get_legacy_keystone_token_url(keystone_config):
    identity_uri = getattr(keystone_config, 'identity_uri', None)
    if not identity_uri:
        prefix = (keystone_config.auth_admin_prefix or '').strip('/')
        identity_uri = '%s://%s:%s/%s' % (
            keystone_config.auth_protocol, keystone_config.auth_host,
            keystone_config.auth_port, prefix,
        )

    identity_uri = identity_uri.rstrip('/')
    if not (constants.KEYSTONE_V2_REGEX.search(identity_uri) or
            constants.KEYSTONE_V3_REGEX.search(identity_uri)):
        version = (keystone_config.auth_version or
                   constants.KEYSTONE_V2_API_VERSION)
        identity_uri = '%s/%s' % (identity_uri, version.strip('/'))
    if constants.KEYSTONE_V3_REGEX.search(identity_uri):
        return _get_keystone_token_url(identity_uri)
    return '%s/tokens' % identity_uri


def _get_vnc_keystone_options(token_url_override):
    kcfg = cfg.CONF.keystone_authtoken
    modern = bool(getattr(kcfg, 'auth_type', None))
    if modern:
        # The loader registers auth_url and the credential options on demand.
        ks_loading.load_auth_from_conf_options(cfg.CONF, 'keystone_authtoken')
        token_url = token_url_override or _get_keystone_token_url(kcfg.auth_url)
    else:
        token_url = token_url_override or _get_legacy_keystone_token_url(kcfg)

    endpoint = urlparse(token_url)
    port = endpoint.port
    if port is None and modern:
        port = 443 if endpoint.scheme == 'https' else 80
    username, password, project_name, domain_name = get_keystone_auth_info(
        kcfg, modern=modern)

    return dict(
        auth_type=constants.KEYSTONE_AUTH,
        auth_protocol=endpoint.scheme,
        auth_host=endpoint.hostname,
        auth_port=port,
        auth_url=endpoint.path,
        auth_token_url=token_url,
        kscafile=kcfg.cafile,
        kscertfile=kcfg.certfile,
        kskeyfile=kcfg.keyfile,
        ksinsecure=getattr(kcfg, 'insecure', False),
        username=username,
        password=password,
        tenant_name=project_name,
        domain_name=domain_name,
    )


def get_vnc_api_instance(wait_for_connect=True):
    """ Instantiates a VncApi object from configured parameters

    Read all necessary configuration options from neutron and contrail core
    plugin configuration files and instantiates a VncApi object with them.
    If authentication strategy is not define, use OpenStack Keystone
    authentication by default.

    :param wait_for_connect: retry connect infinitely when http return code is
        503
    :returns: VncApi object instance
    """
    api_config = cfg.CONF.APISERVER
    api_server_host = api_config.api_server_ip.split()

    auth_options = {'auth_type': 'noauth'}
    if vnc_api_is_authenticated(api_server_host):
        auth_strategy = cfg.CONF.auth_strategy
        if auth_strategy not in VncApi.AUTHN_SUPPORTED_STRATEGIES:
            raise c_exc.AuthStrategyNotSupported(auth_strategy=auth_strategy)
        auth_options = _get_vnc_keystone_options(api_config.auth_token_url)

    return VncApi(
        api_server_host=api_server_host,
        api_server_port=api_config.api_server_port,
        api_server_url=api_config.api_server_base_url,
        api_server_use_ssl=api_config.use_ssl,
        apicafile=api_config.cafile,
        apicertfile=api_config.certfile,
        apikeyfile=api_config.keyfile,
        apiinsecure=api_config.insecure,
        wait_for_connect=wait_for_connect,
        connection_timeout=api_config.connection_timeout,
        timeout=api_config.timeout,
        **auth_options,
    )


def get_tenant_id(context):
    tenant_id = context.get('tenant')
    if tenant_id:
        return tenant_id

    project_id = context.get('_project_id')
    if project_id:
        return project_id

    return None
