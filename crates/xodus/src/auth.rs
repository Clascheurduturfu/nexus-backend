use reqwest::Client;
use xal::client_params::CLIENT_WINDOWS;
use xal::oauth2::basic::BasicTokenType;
use xal::oauth2::{EmptyExtraTokenFields, RedirectUrl, Scope, StandardTokenResponse};
use xal::response::{
    XADDisplayClaims, XATDisplayClaims, XAUDisplayClaims, XSTSDisplayClaims, XTokenResponse,
};
use xal::{
    AuthPromptCallback, Constants, DeviceType, Flows, TokenStore, XalAppParameters,
    XalAuthenticator,
};

use crate::models::live::ExchangeUserTokenOutcome;
use crate::models::secrets::Token;
use crate::models::soap;
use crate::tokens::TokenManager;

type RefreshedUserToken = (String, Token);

/// Validated token types and expiry fields, including an optional refresh credential. Selection is
/// shared by the CLI and service so response ordering cannot change token roles.
pub struct IssuedUserTokens {
    pub token: String,
    pub expiry: i64,
    pub refreshed: Option<(String, Token)>,
}

pub fn issued_user_tokens(outcome: ExchangeUserTokenOutcome) -> Result<IssuedUserTokens, crate::models::secrets::InvalidTokenResponse> {
    use crate::models::secrets::InvalidTokenResponse;
    let responses = match outcome {
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponseCollection(collection)) => collection.security_tokens,
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponse(response)) => vec![*response],
        _ => return Err(InvalidTokenResponse),
    };
    let mut compact = None;
    let mut refreshed = None;
    for response in responses {
        let address = response.applies_to.endpoint_reference.address.clone();
        let expiry = chrono::DateTime::parse_from_rfc3339(&response.lifetime.expires)
            .map_err(|_| InvalidTokenResponse)?.timestamp();
        match Token::try_from(response)? {
            Token::Compact(value) if compact.is_none() && !value.is_empty() && !matches!(value.as_str(), "d=" | "t=") => compact = Some((value, expiry)),
            Token::Legacy(value) if refreshed.is_none() => {
                let address = value.key_name.clone().unwrap_or(address);
                if address.trim().is_empty() { return Err(InvalidTokenResponse); }
                refreshed = Some((address, Token::Legacy(value)));
            }
            _ => return Err(InvalidTokenResponse),
        }
    }
    let (token, expiry) = compact.ok_or(InvalidTokenResponse)?;
    Ok(IssuedUserTokens { token, expiry, refreshed })
}

fn sisu_user_tokens(outcome: ExchangeUserTokenOutcome) -> Result<(String, Option<RefreshedUserToken>), crate::models::secrets::InvalidTokenResponse> {
    let selected = issued_user_tokens(outcome)?;
    Ok((selected.token, selected.refreshed))
}

#[cfg(test)]
mod sisu_response_tests;

fn get_app_params() -> XalAppParameters {
    XalAppParameters {
        client_id: "000000004424da1f".to_string(),
        title_id: Some("704208617".into()),
        auth_scopes: vec![Scope::new(
            xal::Constants::SCOPE_SERVICE_USER_AUTH.to_owned(),
        )],
        redirect_uri: Some(
            RedirectUrl::new(xal::Constants::OAUTH20_DESKTOP_REDIRECT_URL.into()).unwrap(),
        ),
        client_secret: None,
    }
}

pub async fn start_new_session(
    cb: impl AuthPromptCallback,
) -> Result<TokenStore, Box<dyn std::error::Error>> {
    let app_params = get_app_params();
    let mut authenticator = XalAuthenticator::new(app_params, CLIENT_WINDOWS(), "RETAIL".into());
    let ts = Flows::ms_authorization_flow(&mut authenticator, cb, true).await?;
    let ts = Flows::xbox_live_authorization_traditional_flow(
        &mut authenticator,
        ts.live_token,
        Constants::RELYING_PARTY_XBOXLIVE.to_string(),
        xal::AccessTokenPrefix::None,
        false,
    )
    .await?;
    Ok(ts)
}

pub async fn get_xsts_token(
    device_token: Option<&XTokenResponse<XADDisplayClaims>>,
    title_token: Option<&XTokenResponse<XATDisplayClaims>>,
    user_token: Option<&XTokenResponse<XAUDisplayClaims>>,
    relying_party: &str,
) -> Result<XTokenResponse<XSTSDisplayClaims>, xal::Error> {
    let app_params = get_app_params();
    let mut authenticator = XalAuthenticator::new(app_params, CLIENT_WINDOWS(), "RETAIL".into());
    authenticator
        .get_xsts_token(device_token, title_token, user_token, relying_party)
        .await
}

pub async fn refresh_tokens(
    authenticator: &mut XalAuthenticator,
    live_token: StandardTokenResponse<EmptyExtraTokenFields, BasicTokenType>,
) -> Result<TokenStore, Box<dyn std::error::Error>> {
    let ts = Flows::xbox_live_sisu_authorization_flow(authenticator, live_token).await?;
    Ok(ts)
}

pub async fn do_sisu(
    client: &Client,
    manager: &TokenManager,
    client_id: &str,
    title_id: i64,
) -> Result<
    (
        XalAuthenticator,
        xal::response::SisuRPSAuthorizationResponse,
        xal::response::DeviceToken,
    ),
    Box<dyn std::error::Error>,
> {
    do_sisu_role(client,manager,client_id,title_id,crate::tokens::AccountRole::Xbox).await
}

pub async fn do_sisu_role(
    client: &Client,
    manager: &TokenManager,
    client_id: &str,
    title_id: i64,
    role:crate::tokens::AccountRole,
) -> Result<
    (
        XalAuthenticator,
        xal::response::SisuRPSAuthorizationResponse,
        xal::response::DeviceToken,
    ),
    Box<dyn std::error::Error>,
> {
    let mut snapshot = manager.user_token_snapshot_role(role)?;
    let Token::Legacy(token) = snapshot.token() else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };
    let scope = "xboxlive.signin";
    let Token::Legacy(device_token) = manager.get_device_sts_token()? else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };
    let device_token_resp: soap::RequestSecurityTokenResponse =
        crate::api::live::exchange_device_token(
            client,
            device_token.clone(),
            "{28C08266-F973-4AE6-FFE4-409B249F138F}".to_string(),
            "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0".to_owned(),
            Some(soap::PolicyReference::token_broker()),
        )
        .await?;

    let Token::Compact(ms_device_token) = Token::try_from(device_token_resp)? else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };

    let user_token = crate::api::live::exchange_user_token(
        client,
        token,
        "USERNAME".to_string(),
        device_token,
        None,
        Some("Silent".to_string()),
        client_id.to_string(),
        &[
            (
                format!("scope={scope}&api-version=2.0&clientid={client_id}"),
                Some(soap::PolicyReference::token_broker()),
            ),
            ("http://Passport.NET/tb".to_string(), None),
        ],
    )
    .await?;

    let (user_token, refreshed) = sisu_user_tokens(user_token)?;
    manager.accept_user_token_refresh(&mut snapshot, refreshed)?;

    let mut auth = XalAuthenticator::new(
        XalAppParameters {
            client_id: client_id.to_owned(),
            title_id: Some(title_id.to_string()),
            auth_scopes: vec![],
            redirect_uri: None,
            client_secret: None,
        },
        xal::XalClientParameters {
            user_agent: "XAL GRTS 2025.11.20251105.000".to_string(),
            device_type: DeviceType::WIN32,
            client_version: "10.0.22621".to_string(),
            query_display: String::new(),
        },
        "RETAIL".to_owned(),
    );

    let data = auth
        .get_device_token_rps(ms_device_token.to_owned())
        .await?;
    let resp = auth
        .sisu_authorize_rps(&user_token, &data.token, None)
        .await?;
    manager.validate_user_token_snapshot(&snapshot)?;
    Ok((auth, resp, data))
}

/// Read-only sign-in exchange for status queries. The caller supplies an
/// already observed session and device ticket; this path never persists a
/// refreshed user token or mutates the credential store.
pub async fn do_sisu_role_read_only(
    client: &Client,
    snapshot: &crate::tokens::UserTokenSnapshot,
    device_token: &crate::models::secrets::LegacyToken,
    client_id: &str,
    title_id: i64,
) -> Result<
    (
        XalAuthenticator,
        xal::response::SisuRPSAuthorizationResponse,
        xal::response::DeviceToken,
    ),
    Box<dyn std::error::Error>,
> {
    let Token::Legacy(token) = snapshot.token() else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };
    let scope = "xboxlive.signin";
    let device_token_resp: soap::RequestSecurityTokenResponse =
        crate::api::live::exchange_device_token(
            client,
            device_token.clone(),
            "{28C08266-F973-4AE6-FFE4-409B249F138F}".to_string(),
            "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0".to_owned(),
            Some(soap::PolicyReference::token_broker()),
        )
        .await?;
    let Token::Compact(ms_device_token) = Token::try_from(device_token_resp)? else {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "error",
        )));
    };
    let user_token = crate::api::live::exchange_user_token(
        client,
        token,
        "USERNAME".to_string(),
        device_token.clone(),
        None,
        Some("Silent".to_string()),
        client_id.to_string(),
        &[
            (
                format!("scope={scope}&api-version=2.0&clientid={client_id}"),
                Some(soap::PolicyReference::token_broker()),
            ),
            ("http://Passport.NET/tb".to_string(), None),
        ],
    )
    .await?;
    let (user_token, _refreshed) = sisu_user_tokens(user_token)?;
    let mut auth = XalAuthenticator::new(
        XalAppParameters {
            client_id: client_id.to_owned(),
            title_id: Some(title_id.to_string()),
            auth_scopes: vec![],
            redirect_uri: None,
            client_secret: None,
        },
        xal::XalClientParameters {
            user_agent: "XAL GRTS 2025.11.20251105.000".to_string(),
            device_type: DeviceType::WIN32,
            client_version: "10.0.22621".to_string(),
            query_display: String::new(),
        },
        "RETAIL".to_owned(),
    );
    let data = auth.get_device_token_rps(ms_device_token.to_owned()).await?;
    let resp = auth.sisu_authorize_rps(&user_token, &data.token, None).await?;
    Ok((auth, resp, data))
}

#[ignore]
#[tokio::test]
async fn test_minecraft_win_auth() {
    let client = reqwest::Client::new();
    crate::secrets::init_secrets().expect("Unable to initialize credentials");
    let tokens = TokenManager::with_keychain_and_memory();

    let (_, resp, _) = do_sisu(&client, &tokens, "0000000040159362", 896928775)
        .await
        .expect("ok");

    println!("title {}", resp.title_token.token);
    println!("user {}", resp.user_token.token);
    println!("webpage {}", resp.web_page);
}
