"""Modular Microsoft Services Integration Architecture for SafeLink AI.

This module provides non-fabricated status reporting and official OAuth/API
blueprints for Microsoft Defender, Outlook, Microsoft 365, Graph API, and Azure.
Integrations remain inactive until official credentials, tenant configuration,
and user/admin OAuth consent are explicitly supplied via environment variables.
"""

from __future__ import annotations

from config import settings


class MicrosoftIntegrationManager:
    """Inspects configuration readiness and documents official Microsoft auth flows."""

    @staticmethod
    def get_status() -> dict:
        graph_configured = bool(
            settings.MS_GRAPH_TENANT_ID.strip() and settings.MS_GRAPH_CLIENT_ID.strip()
        )
        azure_ai_configured = bool(
            settings.AZURE_AI_ENABLED
            and settings.AZURE_AI_ENDPOINT.strip()
            and settings.AZURE_AI_API_KEY.strip()
            and settings.AZURE_AI_DEPLOYMENT.strip()
        )
        defender_configured = bool(settings.MS_DEFENDER_ENABLED and graph_configured)

        return {
            "any_active": False,
            "requires_credentials": True,
            "password_collection_allowed": False,
            "services": [
                {
                    "id": "microsoft_graph",
                    "name": "Microsoft Graph API",
                    "configured": graph_configured,
                    "active": False,
                    "auth_method": "OAuth 2.0 / MSAL Delegated or Application Consent",
                    "documented_scopes": ["Mail.Read", "User.Read"],
                    "required_env": ["MS_GRAPH_TENANT_ID", "MS_GRAPH_CLIENT_ID"],
                    "purpose": "Consent-based retrieval of suspicious message headers/bodies for M365 triage.",
                },
                {
                    "id": "microsoft_outlook",
                    "name": "Microsoft Outlook Add-in",
                    "configured": graph_configured,
                    "active": False,
                    "auth_method": "Office.js NAA (Nested App Authentication) + Entra ID SSO",
                    "documented_scopes": ["Mail.Read"],
                    "required_env": ["MS_GRAPH_TENANT_ID", "MS_GRAPH_CLIENT_ID"],
                    "purpose": "Display real-time SafeLink AI phishing risk banners inside Outlook Web & Desktop.",
                },
                {
                    "id": "microsoft_defender",
                    "name": "Microsoft Defender for Office 365",
                    "configured": defender_configured,
                    "active": False,
                    "auth_method": "Microsoft Graph Security / Threat Submission API (OAuth 2.0)",
                    "documented_scopes": ["ThreatSubmission.ReadWrite"],
                    "required_env": ["MS_DEFENDER_ENABLED", "MS_GRAPH_TENANT_ID", "MS_GRAPH_CLIENT_ID"],
                    "purpose": "Submit verified user-reported phishing URLs/emails to tenant Defender queues.",
                },
                {
                    "id": "microsoft_365",
                    "name": "Microsoft 365 Security Awareness",
                    "configured": graph_configured,
                    "active": False,
                    "auth_method": "Microsoft Entra ID Enterprise App Registration",
                    "documented_scopes": ["SecurityEvents.Read.All"],
                    "required_env": ["MS_GRAPH_TENANT_ID", "MS_GRAPH_CLIENT_ID"],
                    "purpose": "Aggregate tenant awareness reports and protect against M365 brand impersonation.",
                },
                {
                    "id": "microsoft_azure",
                    "name": "Microsoft Azure & Azure AI Foundry",
                    "configured": azure_ai_configured,
                    "active": False,
                    "auth_method": "Azure Managed Identity (DefaultAzureCredential) or API Key",
                    "documented_scopes": ["Azure AI Inference Endpoint"],
                    "required_env": ["AZURE_AI_ENABLED", "AZURE_AI_ENDPOINT", "AZURE_AI_DEPLOYMENT", "AZURE_AI_API_KEY"],
                    "purpose": "Optional cloud LLM enrichment and containerized FastAPI hosting on Azure App Service.",
                },
            ],
        }
