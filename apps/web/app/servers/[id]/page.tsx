import { redirect } from 'next/navigation';

export default async function ServerDetailIndexPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  redirect(`/servers/${id}/overview`);
}
