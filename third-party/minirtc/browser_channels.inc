// SPDX-License-Identifier: LGPL-3.0-only
// Included in DataChannelConnection::CreateDataChannelConnection in the pinned
// engine. IDs match the Rust/WASM RTCPeerConnection configuration.
const std::map<std::string, uint16_t> negotiated_ids = {
    {"nestlink-control-v1", 0}, {"nestlink-file-read-v1", 2},
    {"nestlink-file-write-v1", 4}, {"nestlink-clipboard-read-v1", 6},
    {"nestlink-clipboard-write-v1", 8}
};
for (const auto& [label, reliable] : media_stream_ids_.data) {
    if (!reliable) throw std::runtime_error("unreliable NestLink SCTP channel");
    ::rtc::DataChannelInit options;
    options.negotiated = true;
    options.id = negotiated_ids.at(label);
    auto channel = peer_connection->createDataChannel(label, options);
    channel->onMessage([callbacks = callbacks_, source = label, remote_user_id](auto message) {
        if (!std::holds_alternative<::rtc::binary>(message) || !callbacks.on_receive_data_buffer) return;
        const auto& data = std::get<::rtc::binary>(message);
        if (data.empty() || data.size() > 65536) return;
        callbacks.on_receive_data_buffer(reinterpret_cast<const char*>(data.data()), data.size(),
            remote_user_id.data(), remote_user_id.size(), source.data(), source.size(), callbacks.user_data);
    });
    dc_transport->AddDataStream(label, channel);
    if (options.id == 0) {
        // This internal alias feeds the existing readiness check only.
        dc_transport->AddDataStream("data-stream", channel);
        channel->onOpen([this, weak = make_weak_ptr(dc_transport), remote_user_id] {
            auto owner = weak.lock();
            if (!owner || owner != dc_transport_ ||
                owner->GetPeerConnection()->state() != ::rtc::PeerConnection::State::Connected ||
                dc_ready_.exchange(true)) return;
            callbacks_.on_connection_status(MiniRtcConnectionConnected, remote_user_id.data(),
                                             remote_user_id.size(), callbacks_.user_data);
        });
    }
}
