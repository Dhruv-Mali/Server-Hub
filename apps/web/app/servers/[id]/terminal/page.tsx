import { redirect } from 'next/navigation';

export default async function ServerTerminalRedirectPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  redirect(`/terminal?serverId=${encodeURIComponent(id)}`);
}
