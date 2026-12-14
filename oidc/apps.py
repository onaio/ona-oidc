"""
Application Module for oidc app
"""

from django.apps import AppConfig
from django.core.checks import Tags, register
from django.utils.translation import gettext_lazy as _


class oidcConfig(AppConfig):
    """
    oidc Config Class
    """

    name = "oidc"
    app_label = "oidc"
    verbose_name = _("OpenID Connect")

    def ready(self):
        """
        Register the security checks, and fail at startup when browser
        binding is enforced on a cache that cannot store login bindings.
        """
        from oidc.checks import (
            check_request_mode,
            check_step_up_accepts_no_auth_time,
            check_step_up_configuration,
            check_step_up_demands_fresh_authentication,
            check_step_up_email_is_verified,
            check_step_up_error_reports_hide_the_callback,
            check_step_up_grants_use_a_shared_cache,
            check_step_up_keys_are_known,
            check_step_up_popup_origin_is_set,
            check_step_up_subject_field_exists,
            check_step_up_subject_is_not_a_username,
            check_step_up_trusts_one_issuer,
            check_step_up_uses_https,
        )
        from oidc.login_binding import check_login_binding_cache

        register(check_request_mode, Tags.security)
        register(check_step_up_configuration, Tags.security)
        register(check_step_up_demands_fresh_authentication, Tags.security)
        register(check_step_up_grants_use_a_shared_cache, Tags.security)
        register(check_step_up_popup_origin_is_set, Tags.security)
        register(check_step_up_subject_field_exists, Tags.security)
        register(check_step_up_email_is_verified, Tags.security)
        register(check_step_up_subject_is_not_a_username, Tags.security)
        register(check_step_up_trusts_one_issuer, Tags.security)
        register(check_step_up_error_reports_hide_the_callback, Tags.security)
        register(check_step_up_accepts_no_auth_time, Tags.security)
        register(check_step_up_keys_are_known, Tags.security)
        register(check_step_up_uses_https, Tags.security)
        check_login_binding_cache()
