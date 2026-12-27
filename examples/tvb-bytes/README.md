# Tvb bytes and Proto metadata (RC56)

Import the Lua file or exact converter-generated JS, enable only one, and load tvb-bytes.pcap (UDP destination port 32456). The first packet contains 00 AB FF 12. The protocol column is TVBHEX, hex fields are 00ABFF12, ABx%FF, and ab:ff. Name=TVBHEX, description=TVB hex example, length=4, and tostring=ABFF. The fourth packet is rejected because it is too short. Both native lowercase and PacketExplorer camel-case alias are tested; the alias is not Wireshark's spelling.
