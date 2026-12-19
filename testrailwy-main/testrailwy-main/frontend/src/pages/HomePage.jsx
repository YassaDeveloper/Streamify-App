import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  getOutgoingFriendReqs,
  getRecommendedUsers,
  getUserFriends,
  sendFriendRequest,
} from "../lib/api";
import { Link } from "react-router";
import { CheckCircleIcon, SearchIcon, UserPlusIcon, UsersIcon } from "lucide-react";

import { capitialize } from "../lib/utils";

import FriendCard, { getLanguageFlag } from "../components/FriendCard";
import NoFriendsFound from "../components/NoFriendsFound";
import { useT } from "../i18n";

const SEARCH_MIN_LENGTH = 3;

const HomePage = () => {
  const t = useT();
  const queryClient = useQueryClient();
  const [outgoingRequestsIds, setOutgoingRequestsIds] = useState(new Set());
  const [search, setSearch] = useState("");
  const trimmedSearch = search.trim();
  // 1-2 characters: keep showing the suggestions list instead of searching.
  const searchTerm = trimmedSearch.length >= SEARCH_MIN_LENGTH ? trimmedSearch : "";
  const isSearching = searchTerm.length > 0;

  const { data: friends = [], isLoading: loadingFriends } = useQuery({
    queryKey: ["friends"],
    queryFn: getUserFriends,
  });

  // Without a query the API returns a short list of suggested learners;
  // with a query it searches by name. At most 20 minimal profiles.
  const { data: recommendedUsers = [], isLoading: loadingUsers } = useQuery({
    queryKey: ["users", searchTerm],
    queryFn: () => getRecommendedUsers(searchTerm),
  });

  const { data: outgoingFriendReqs } = useQuery({
    queryKey: ["outgoingFriendReqs"],
    queryFn: getOutgoingFriendReqs,
  });

  const { mutate: sendRequestMutation, isPending } = useMutation({
    mutationFn: sendFriendRequest,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["outgoingFriendReqs"] }),
  });

  useEffect(() => {
    const outgoingIds = new Set();
    if (outgoingFriendReqs && outgoingFriendReqs.length > 0) {
      outgoingFriendReqs.forEach((req) => {
        outgoingIds.add(req.recipient._id);
      });
      setOutgoingRequestsIds(outgoingIds);
    }
  }, [outgoingFriendReqs]);

  return (
    <div className="p-4 sm:p-6 lg:p-8">
      <div className="container mx-auto space-y-10">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">{t("Your Friends")}</h2>
          <Link to="/notifications" className="btn btn-outline btn-sm">
            <UsersIcon className="me-2 size-4" />
            {t("Friend Requests")}
          </Link>
        </div>

        {loadingFriends ? (
          <div className="flex justify-center py-12">
            <span className="loading loading-spinner loading-lg" />
          </div>
        ) : friends.length === 0 ? (
          <NoFriendsFound />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
            {friends.map((friend) => (
              <FriendCard key={friend._id} friend={friend} />
            ))}
          </div>
        )}

        <section>
          <div className="mb-6 sm:mb-8">
            <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
              <div>
                <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">{t("Meet New Learners")}</h2>
                <p className="opacity-70">
                  {t("Browse learners or search for language exchange partners by name")}
                </p>
              </div>
            </div>

            <div className="relative mt-4 max-w-md">
              <SearchIcon className="size-4 absolute start-3 top-1/2 -translate-y-1/2 opacity-60" />
              <input
                type="search"
                className="input input-bordered w-full ps-9"
                placeholder={t("Search users by name")}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                maxLength={80}
              />
            </div>
          </div>

          {loadingUsers ? (
            <div className="flex justify-center py-12">
              <span className="loading loading-spinner loading-lg" />
            </div>
          ) : recommendedUsers.length === 0 ? (
            <div className="card bg-base-200 p-6 text-center">
              <h3 className="font-semibold text-lg mb-2">{t("No users found")}</h3>
              <p className="text-base-content opacity-70">
                {isSearching
                  ? t("Try a different name.")
                  : t("No other learners are registered yet.")}
              </p>
            </div>
          ) : (
            <>
              <h3 className="text-lg font-semibold mb-3">
                {isSearching ? t("Search results") : t("Suggested learners")}
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
              {recommendedUsers.map((user) => {
                const hasRequestBeenSent = outgoingRequestsIds.has(user._id);

                return (
                  <div
                    key={user._id}
                    className="card bg-base-200 hover:shadow-lg transition-all duration-300"
                  >
                    <div className="card-body p-5 space-y-4">
                      <div className="flex items-center gap-3">
                        <div className="avatar size-16 rounded-full">
                          <img src={user.profilePic} alt={user.fullName} />
                        </div>

                        <div>
                          <h3 className="font-semibold text-lg">{user.fullName}</h3>
                        </div>
                      </div>

                      {/* Languages with flags */}
                      <div className="flex flex-wrap gap-1.5">
                        <span className="badge badge-secondary">
                          {getLanguageFlag(user.nativeLanguage)}
                          {t("Native:")} {capitialize(user.nativeLanguage)}
                        </span>
                        <span className="badge badge-outline">
                          {getLanguageFlag(user.learningLanguage)}
                          {t("Learning:")} {capitialize(user.learningLanguage)}
                        </span>
                      </div>

                      {/* Action button */}
                      <button
                        className={`btn w-full mt-2 ${
                          hasRequestBeenSent ? "btn-disabled" : "btn-primary"
                        } `}
                        onClick={() => sendRequestMutation(user._id)}
                        disabled={hasRequestBeenSent || isPending}
                      >
                        {hasRequestBeenSent ? (
                          <>
                            <CheckCircleIcon className="size-4 me-2" />
                            {t("Request Sent")}
                          </>
                        ) : (
                          <>
                            <UserPlusIcon className="size-4 me-2" />
                            {t("Send Friend Request")}
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                );
              })}
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
};

export default HomePage;
