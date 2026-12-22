use super::validation::{MAX_OUTBOUND_SOURCE_IP_BYTES, MAX_OUTBOUND_SOURCE_IPS, ValidationError};

pub fn normalize_outbound_source_ips(
    source_ips: &[String],
) -> std::result::Result<Vec<String>, ValidationError> {
    if source_ips.len() > MAX_OUTBOUND_SOURCE_IPS {
        return Err(ValidationError::TooManyOutboundSourceIps);
    }
    let mut normalized = Vec::with_capacity(source_ips.len());
    for source_ip in source_ips {
        let value = normalize_outbound_source_ip(source_ip)?;
        if !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    Ok(normalized)
}

pub fn normalize_outbound_source_ip(
    source_ip: &str,
) -> std::result::Result<String, ValidationError> {
    let source_ip = source_ip.trim();
    if source_ip.len() > MAX_OUTBOUND_SOURCE_IP_BYTES {
        return Err(ValidationError::OutboundSourceIpTooLong(
            source_ip.to_string(),
        ));
    }
    let address = source_ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| ValidationError::InvalidOutboundSourceIp(source_ip.to_string()))?;
    let unusable = match address {
        std::net::IpAddr::V4(address) => {
            address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || address.is_broadcast()
                || address.octets()[0..2] == [169, 254]
        }
        std::net::IpAddr::V6(address) => {
            address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || (address.segments()[0] & 0xffc0) == 0xfe80
        }
    };
    if unusable {
        return Err(ValidationError::InvalidOutboundSourceIp(
            source_ip.to_string(),
        ));
    }
    Ok(address.to_string())
}
