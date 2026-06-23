# Patch: Add Zeek Network Layer to TracesFlow.tsx

Apply the following diff to `ui/app/pages/TracesFlow.tsx` in the traces-flow repo.

## 1. Add import at top of file

```tsx
import { ZeekTracePanel } from "../components/ZeekTracePanel";
```

## 2. Add state in TracesFlow component (after `selectedPath` state)

```tsx
const [zeekTrace, setZeekTrace] = useState<{ traceId: string; spanId: string } | null>(null);
```

## 3. Add handler (after `handleBackToServices`)

```tsx
const handleOpenZeekPanel = (traceId: string, spanId: string) => {
  setZeekTrace({ traceId, spanId });
};

const handleCloseZeekPanel = () => {
  setZeekTrace(null);
};
```

## 4. Pass the handler down to TracesTable

Replace the `<TracesTable>` usage:

```tsx
<TracesTable
  path={selectedPath}
  filters={filters}
  rootServiceId={selectedService.serviceId}
  rootServiceName={selectedService.serviceName}
  onOpenZeekPanel={handleOpenZeekPanel}   // ← add this prop
/>
```

## 5. Render the Zeek panel below TracesTable

```tsx
{zeekTrace && (
  <ZeekTracePanel
    traceId={zeekTrace.traceId}
    spanId={zeekTrace.spanId}
    timeframeExpression={
      filters.timeframe?.from.type === "expression"
        ? filters.timeframe.from.value
        : `timestamp("${filters.timeframe?.from.absoluteDate}")`
    }
    onClose={handleCloseZeekPanel}
  />
)}
```

---

# Patch: Add "Network" button to TracesTable.tsx

In `ui/app/components/TracesTable.tsx`:

## 1. Add prop to TracesTableProps interface

```tsx
interface TracesTableProps {
  path: string[];
  filters: FilterValues;
  rootServiceId: string;
  rootServiceName: string;
  onOpenZeekPanel?: (traceId: string, spanId: string) => void;  // ← add
}
```

## 2. Destructure the new prop

```tsx
export const TracesTable: React.FC<TracesTableProps> = ({
  path, filters, rootServiceId, rootServiceName,
  onOpenZeekPanel,   // ← add
}) => {
```

## 3. Add "Network" column to the DataTable

In the columns definition, add after the "Open Trace" button column:

```tsx
{
  id: "network",
  header: "Network",
  accessor: "traceId",
  cell: ({ value: traceId, row }) => {
    // Use the root span ID of this trace for Zeek lookup
    const rootSpanId = row.original.rootSpanId ?? "";
    return onOpenZeekPanel ? (
      <Button
        variant="default"
        color="primary"
        onClick={() => onOpenZeekPanel(traceId, rootSpanId)}
        style={{ whiteSpace: "nowrap" }}
      >
        🔍 Network
      </Button>
    ) : null;
  },
},
```

## 4. Expose rootSpanId in trace data

In the `useMemo` that builds `traceRows`, add `rootSpanId` to each row:

```tsx
// Find the root span for this trace (the one with no parent in our set)
const rootSpan = spans.find(s => !spans.some(p => p.spanId === s.parentId));
return {
  traceId: tid,
  startTime: ...,
  duration: ...,
  status: ...,
  services: ...,
  rootSpanId: rootSpan?.spanId ?? "",   // ← add
};
```
