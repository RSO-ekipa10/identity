<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("organizationSelectTitle")}
    <#elseif section = "form">
        <form action="${url.loginAction}" class="form-vertical" method="post">
            <div id="kc-user-organizations" class="${properties.kcFormGroupClass!}">
                <h2>${msg("organization.select")}</h2>

                <ul class="${properties.kcFormSocialAccountListClass!} <#if user.organizations?size gt 3>${properties.kcFormSocialAccountListGridClass!}</#if>">
                    <#list user.organizations as organization>
                        <#-- Name and alias are the tenant id, which lookups and tokens use. The tenants service writes the
                             readable name and the status into these two attributes. A name is user input: it stays escaped. -->
                        <#assign displayNames = (organization.attributes.displayName)![]>
                        <#assign suspended = ((organization.attributes.status)![])?seq_contains("suspended")>
                        <li>
                            <#-- A suspended organization stays selectable (ADR-066): its members still read and withdraw. -->
                            <button type="submit" id="organization-${organization.alias}" class="${properties.kcFormSocialAccountListButtonClass!} <#if user.organizations?size gt 3>${properties.kcFormSocialAccountGridItem!}</#if>"
                               name="kc.org" value="${organization.alias!}">
                                <span class="${properties.kcFormSocialAccountNameClass!}<#if suspended> ${properties.kcOrganizationSuspendedClass!}</#if>"><#if displayNames?has_content && displayNames[0]?has_content>${displayNames[0]}<#else>${organization.name!}</#if><#if suspended> ${msg("organizationSuspended")}</#if></span>
                            </button>
                        </li>
                    </#list>
                </ul>
            </div>
        </form>
    </#if>

</@layout.registrationLayout>
