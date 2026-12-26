<#import "field.ftl" as field>
<#-- "Sign out from other devices" on the pages for a new password or a new second factor. Keycloak leaves it unticked. -->
<#macro logoutOtherSessions>
  <@field.checkbox name="logout-sessions" label=msg("logoutOtherSessions") value=true />
</#macro>
