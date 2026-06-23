/**
 * ZeekTracePanel — drop into TracesTable.tsx as an expandable row detail.
 *
 * Usage in TracesTable:
 *   1. Import ZeekTracePanel
 *   2. Add onRowExpand state: const [expandedTrace, setExpandedTrace] = useState<{traceId:string, spanId:string}|null>(null)
 *   3. In the DataTable row, add an "Network" button that sets expandedTrace
 *   4. Below the DataTable render: {expandedTrace && <ZeekTracePanel {...expandedTrace} onClose={() => setExpandedTrace(null)} />}
 */
import React from "react";
import { Flex } from "@dynatrace/strato-components/layouts";
import { Heading } from "@dynatrace/strato-components/typography";
import { Button } from "@dynatrace/strato-components/buttons";
import { Surface } from "@dynatrace/strato-components/layouts";
import { Divider } from "@dynatrace/strato-components/layouts";
import { XmarkIcon, NetworkIcon } from "@dynatrace/strato-icons";
import { ZeekNetworkHops } from "./ZeekNetworkHops";

interface ZeekTracePanelProps {
  traceId: string;
  spanId: string;
  timeframeExpression?: string;
  onClose: () => void;
}

export const ZeekTracePanel: React.FC<ZeekTracePanelProps> = ({
  traceId,
  spanId,
  timeframeExpression,
  onClose,
}) => {
  return (
    <Surface>
      <Flex flexDirection="column" padding={16} gap={12}>
        {/* Panel header */}
        <Flex flexDirection="row" alignItems="center" justifyContent="space-between">
          <Flex flexDirection="row" alignItems="center" gap={8}>
            <NetworkIcon />
            <Heading level={5} style={{ margin: 0 }}>
              Network Layer — Zeek NSM
            </Heading>
          </Flex>
          <Button variant="default" color="neutral" onClick={onClose}>
            <Button.Prefix>
              <XmarkIcon />
            </Button.Prefix>
            Close
          </Button>
        </Flex>

        <Divider />

        <ZeekNetworkHops
          traceId={traceId}
          spanId={spanId}
          timeframeExpression={timeframeExpression}
        />
      </Flex>
    </Surface>
  );
};
