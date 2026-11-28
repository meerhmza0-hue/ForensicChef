/**
 * What ForensicChef knows about each SRUM table. Tables not listed here are
 * still shown, with their columns read from the database catalog.
 *
 * Column formats:
 *   int       whole number, exactly as stored
 *   filetime  FILETIME (100 ns since 1601) written by Windows in UTC
 *   luid      network interface LUID (interface type is in the top 16 bits)
 *   hex       binary shown as hex
 */

export type ColumnFormat = 'int' | 'filetime' | 'luid' | 'hex';

export interface KnownTable {
  guid: string;
  name: string;
  section: 'Apps' | 'Network' | 'Power' | 'Notifications';
  /** Shown as its own category in the Data tab (SrumECmd's main tables). */
  main?: boolean;
  description: string;
  /** Column name to format. Columns not listed are formatted by their type. */
  formats?: Record<string, ColumnFormat>;
  /** Friendlier column labels. */
  labels?: Record<string, string>;
  /** Shown above the table. */
  notes?: string[];
}

export const KNOWN_TABLES: KnownTable[] = [
  {
    guid: '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}',
    main: true,
    name: 'App Resource Usage',
    section: 'Apps',
    description: 'CPU cycle time, context switches and disk bytes read and written per app and user, foreground and background.',
  },
  {
    guid: '{5C8CF1C7-7257-4F13-B223-970EF5939312}',
    main: true,
    name: 'AppTimelineProvider',
    section: 'Apps',
    description: 'Per app: how long it ran, was in focus, received input, played or recorded audio.',
    formats: { EndTime: 'filetime' },
    labels: { EndTime: 'EndTime (UTC)' },
    notes: [
      'Columns ending in "S" are seconds and "MS" are milliseconds, as stored. Columns ending in "Timeline" are stored bit patterns and are shown as raw numbers.',
    ],
  },
  {
    guid: '{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}',
    main: true,
    name: 'vfuprov',
    section: 'Apps',
    description: 'Start and end times per app, from the vfuprov provider.',
    formats: { StartTime: 'filetime', EndTime: 'filetime', Usage: 'hex' },
    labels: { StartTime: 'StartTime (UTC)', EndTime: 'EndTime (UTC)' },
  },
  {
    guid: '{973F5D5C-1D90-4944-BE8E-24B94231A174}',
    main: true,
    name: 'Network Usage',
    section: 'Network',
    description: 'Bytes sent and received per app and user, with the network interface and profile used.',
    formats: { InterfaceLuid: 'luid' },
  },
  {
    guid: '{DD6636C4-8929-4683-974E-22C046A43763}',
    main: true,
    name: 'Network Connection',
    section: 'Network',
    description: 'When each network interface and profile was connected, and for how long.',
    formats: { InterfaceLuid: 'luid', ConnectStartTime: 'filetime' },
    labels: { ConnectStartTime: 'ConnectStartTime (UTC)', ConnectedTime: 'ConnectedTime (seconds)' },
  },
  {
    guid: '{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}',
    main: true,
    name: 'Push Notification',
    section: 'Notifications',
    description: 'Windows Push Notification activity per app: notification type and payload size.',
  },
  {
    guid: '{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}',
    main: true,
    name: 'Energy Usage',
    section: 'Power',
    description: 'Battery charge level, capacity and cycle count over time.',
    formats: { EventTimestamp: 'filetime' },
    labels: { EventTimestamp: 'EventTimestamp (UTC)' },
  },
  {
    guid: '{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT',
    name: 'Energy Usage (long term)',
    section: 'Power',
    description: 'Long-term battery and power totals.',
  },
  {
    guid: '{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}',
    name: 'Energy Estimation',
    section: 'Power',
    description: 'Energy estimates per app. The data blob format is not documented, so it is shown as hex.',
    formats: { BinaryData: 'hex' },
  },
  {
    guid: '{B6D82AF1-F780-4E17-8077-6CB9AD8A6FC4}',
    name: 'Energy Data (tagged)',
    section: 'Power',
    description: 'Tagged energy records. The data blob format is not documented, so it is shown as hex.',
    formats: { 'Energy Data': 'hex' },
  },
];

export function knownTable(name: string): KnownTable | undefined {
  const up = name.toUpperCase();
  return KNOWN_TABLES.find((t) => t.guid === up);
}

/** Interface types from the top 16 bits of a NET_LUID (IANA ifType). */
export const IF_TYPES: Record<number, string> = {
  1: 'Other',
  6: 'Ethernet',
  23: 'PPP',
  24: 'Loopback',
  53: 'Proprietary virtual',
  71: 'Wi-Fi',
  131: 'Tunnel',
  144: 'IEEE 1394',
  243: 'Mobile broadband (GSM)',
  244: 'Mobile broadband (CDMA)',
};

/** SRUM id map types (SruDbIdMapTable.IdType). */
export const ID_TYPES: Record<number, string> = {
  0: 'Program',
  1: 'Service',
  2: 'App package',
  3: 'User SID',
};
