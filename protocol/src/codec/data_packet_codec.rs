use crate::message::DataPacket;
use std::io;

const HEADER_LEN: usize = 3;

pub(super) fn encode(packet: DataPacket) -> io::Result<Vec<u8>> {
    let stream_id = packet.stream_id.as_bytes();
    let stream_id_len = u16::try_from(stream_id.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TCP stream ID is too long"))?;
    let total_len = HEADER_LEN
        .checked_add(stream_id.len())
        .and_then(|len| len.checked_add(packet.data.len()))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TCP data packet is too large")
        })?;

    // Reserve once and append sequentially: the previous approach resized the
    // data buffer in place and then `copy_within`-moved the whole payload, which
    // cost an extra full-buffer memmove on every data frame.
    let mut payload = Vec::with_capacity(total_len);
    payload.push(u8::from(packet.is_end));
    payload.extend_from_slice(&stream_id_len.to_be_bytes());
    payload.extend_from_slice(stream_id);
    payload.extend_from_slice(&packet.data);
    Ok(payload)
}

pub(super) fn decode(mut payload: Vec<u8>) -> io::Result<DataPacket> {
    if payload.len() < HEADER_LEN || payload[0] > 1 {
        return Err(invalid_packet());
    }
    let is_end = payload[0] == 1;
    let stream_id_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    let header_len = HEADER_LEN
        .checked_add(stream_id_len)
        .filter(|length| *length <= payload.len())
        .ok_or_else(invalid_packet)?;
    let stream_id = std::str::from_utf8(&payload[HEADER_LEN..header_len])
        .map_err(|_| invalid_packet())?
        .to_owned();
    let data_len = payload.len() - header_len;
    payload.copy_within(header_len.., 0);
    payload.truncate(data_len);
    Ok(DataPacket {
        stream_id,
        data: payload,
        is_end,
    })
}

fn invalid_packet() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TCP data packet")
}
