### Fixed

- A message whose decrypted content is a JSON array instead of a JSON object is now refused, as the Marmot protocol
  requires. Before, MDK accepted an array that listed the six event values in order. Clients that refuse such a message
  could then disagree with MDK about which messages count. MDK itself never sends this form.
