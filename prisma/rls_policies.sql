-- Enable Row-Level Security on users and audit_logs
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- Users can read their own profile
CREATE POLICY "Users can view own profile"
ON public.users
FOR SELECT
USING (auth.uid() = id);

-- Users can update their own non-privileged profile fields
CREATE POLICY "Users can update own profile"
ON public.users
FOR UPDATE
USING (auth.uid() = id)
WITH CHECK (auth.uid() = id);

-- Admins can view all users (checked via JWT app_metadata.role)
CREATE POLICY "Admins can view all users"
ON public.users
FOR SELECT
USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'ADMIN');

-- Admins can view audit logs
CREATE POLICY "Admins can view audit logs"
ON public.audit_logs
FOR SELECT
USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'ADMIN');

-- Storage bucket policies for 'avatars'
-- (Run after creating the 'avatars' bucket in Supabase Storage)
CREATE POLICY "Authenticated users can upload own avatar"
ON storage.objects
FOR INSERT
TO authenticated
WITH CHECK (
  bucket_id = 'avatars'
  AND (storage.foldername(name))[1] = auth.uid()::text
);

CREATE POLICY "Public can view avatars"
ON storage.objects
FOR SELECT
TO public
USING (bucket_id = 'avatars');
