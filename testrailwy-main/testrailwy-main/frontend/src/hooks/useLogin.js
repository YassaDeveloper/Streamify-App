import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import toast from "react-hot-toast";
import { login } from "../lib/api";
import { clearIdentityLock } from "../lib/crypto/vault";

const useLogin = () => {
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const { mutate, isPending, error } = useMutation({
    mutationFn: async ({ loginData }) => {
      const data = await login(loginData);
      // A fresh login always starts with a locked tab. The global
      // IdentityUnlockModal asks for the password again and decrypts the key
      // backup locally — even when this tab still has a session cache.
      clearIdentityLock();
      return data;
    },
    onSuccess: (data) => {
      queryClient.setQueryData(["authUser"], { success: true, user: data.user });
      queryClient.invalidateQueries({ queryKey: ["authUser"] });
      toast.success("Welcome back!");
      navigate(data.user?.isOnboarded ? "/" : "/onboarding", { replace: true });
    },
  });

  return { error, isPending, loginMutation: (loginData) => mutate({ loginData }) };
};

export default useLogin;
